"""Actionable next steps: answers "okay, so what do I do now?" for every case.

Deterministic user education: no AI required, works offline, and shows up in
the UI, the CLI, and the exported report.
"""

from __future__ import annotations

from .models import BAD, Finding


def advice_for(kind: str, verdict: str, findings: list[Finding]) -> list[str]:
    """Steps specific to THIS message: how to report it, and anything the
    evidence adds (a flagged attachment, forwarding-related auth failures).

    The general "what to do / what not to do / if you already clicked"
    guidance lives in playbooks.py and is shown next to every verdict, so
    it isn't repeated here."""
    sms = kind == "sms"
    bad_categories = {f.category for f in findings if f.severity == BAD}
    # People also paste or screenshot emails and chats here, above all on a
    # phone, so the steps can't assume it came as a text.
    # Official pages in these four countries say 7726 works and is free. In
    # Australia and Ireland they don't name it, so there the button is the
    # answer.
    report = ("in Canada, the US, the UK or New Zealand, forward a text to "
              "7726 for free. Anywhere else, or if it wasn't a text, use the "
              "app's \"Report\" or \"Block\" button."
              if sms else
              'use your mail app\'s "Report phishing" button, or forward '
              "it to reportphishing@apwg.org.")
    steps: list[str] = []

    if verdict == "MALICIOUS":
        if "attachment" in bad_categories:
            steps.append("Do not open the attachment. Our checks or threat "
                         "intelligence flagged it as high risk.")
        steps.append("Report it: " + report)
        steps.append("Block the sender, then delete the message.")
    elif verdict == "SUSPICIOUS":
        steps.append("Treat the links and phone numbers in this message as "
                     "unsafe until you have checked another way.")
        steps.append("If it turns out to be fake, report it: " + report)
    else:  # LIKELY CLEAN
        if any(f.category == "auth" and "forward" in f.title.lower()
               for f in findings):
            steps.append("The authentication failures here come from the "
                         "message being forwarded. That pattern is normal "
                         "and not evidence of spoofing.")
        steps.append("If it does turn out to be fake, report it: " + report)
    return steps

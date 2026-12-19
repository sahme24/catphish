"""What the extension shows never names the AI company or model: people see
"our AI" or "our AI provider". Its privacy policy may still name the
processor, as the law asks."""

import re
from pathlib import Path

EXTENSION = Path(__file__).resolve().parents[1] / "extension"
ALLOWED = {EXTENSION / "privacy-policy.md"}
NAMES = re.compile(r"\b(Claude|Anthropic)\b")


def shipped_text_files():
    for path in sorted(EXTENSION.rglob("*")):
        if not path.is_file() or path in ALLOWED or path.suffix not in {".js", ".html", ".css", ".json", ".md"}:
            continue
        if {"test", "dist"} & set(path.relative_to(EXTENSION).parts):
            continue
        yield path


def test_no_ai_company_or_model_name_in_extension_wording():
    found = [f"{path.relative_to(EXTENSION)}:{number}: {line.strip()[:100]}"
             for path in shipped_text_files()
             for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
             if NAMES.search(line)]
    assert not found, "\n".join(found)


def test_the_check_reads_the_scan_disclosure():
    # Guards the check itself: the consent text is among the files read.
    assert EXTENSION / "content" / "privacy.js" in set(shipped_text_files())


def test_the_privacy_policy_may_name_the_processor():
    assert NAMES.search((EXTENSION / "privacy-policy.md").read_text(encoding="utf-8"))


MAKER_NOTE = re.compile(r"free for everyone|your own AI key|Did it get one wrong", re.IGNORECASE)


def test_no_maker_note_in_the_extension():
    found = [f"{path.relative_to(EXTENSION)}:{number}"
             for path in shipped_text_files()
             for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
             if MAKER_NOTE.search(line)]
    assert not found, found

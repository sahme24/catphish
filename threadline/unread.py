"""Emails that hold no words we could read.

A locked email, one whose words stand in a picture and one with nothing but a
file leave every word check with nothing to look at. They find nothing, and that
says nothing, so the result has to say we couldn't read the email. One with only
a subject isn't among them: there was nothing more to read.
"""

from __future__ import annotations

import re

from . import outcome
from .parser import ParsedEmail

_A_WORD = re.compile(r"[^\W\d_]{2,}")
_AN_ADDRESS = re.compile(r"\bhttps?://\S+|\bwww\.\S+", re.I)
# A locked message pasted into an ordinary one, and the line that stands in front of one.
_LOCKED_BLOCK = re.compile(r"-----BEGIN PGP MESSAGE-----.*?(?:-----END PGP MESSAGE-----|\Z)|^Version: \d+\s*?$", re.S | re.M)
_LOCKED_EMAIL = re.compile(rb"^content-type:\s*(?:multipart/encrypted|application/(?:x-)?pkcs7-mime)\b", re.I | re.M)
_A_PICTURE = re.compile(r"<img\b[^<>]*|\bbackground(?:-image)?\s{0,9}[:=][^<>;]{0,40}//[^<>;]*", re.I)
# One point by one point: it shows nothing, and is only there to count readers.
_A_DOT = re.compile(r"\b(?:width|height)\s{0,9}[=:]\s{0,9}[\"']?\s{0,9}[0-3](?:px)?\b", re.I)


def words_in(text: str) -> bool:
    """Whether a text holds words, and not just the address of a link."""
    return bool(_A_WORD.search(_AN_ADDRESS.sub(" ", text)))


def why(email: ParsedEmail, picture_words: bool) -> str:
    """What kept us from reading this email (outcome.LOCKED and the others), or
    "" when we read words in it or it holds nothing more to read.
    `picture_words` says we read words in a picture that came with it."""
    if picture_words or words_in(_LOCKED_BLOCK.sub(" ", email.body_seen)):
        return ""
    if _LOCKED_BLOCK.search(email.body_seen) or _LOCKED_EMAIL.search(email.raw):
        return outcome.LOCKED
    pictures = [tag for page in email.pages for tag in _A_PICTURE.findall(page) if not _A_DOT.search(tag)]
    if any("//" in tag for tag in pictures):
        return outcome.WEB_PICTURE
    if pictures or email.images:
        return outcome.SENT_PICTURE
    return outcome.ONLY_FILE if email.attachments else ""

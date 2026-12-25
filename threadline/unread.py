"""Emails that hold no words we could read.

A locked email, one whose words stand in a picture and one with nothing but a
file leave every word check with nothing to look at. They find nothing, and that
says nothing, so the result has to say we couldn't read the email. One with only
a subject isn't among them: there was nothing more to read.
"""

from __future__ import annotations

import re
import unicodedata

from . import outcome
from .parser import ParsedEmail

# Two letters, or one sign of a script where a sign is a word. Hindi, Arabic and Thai
# write vowels as marks on a letter: those stand here as "\0", see words_in.
_A_WORD = re.compile(r"[^\W\d_](?:[^\W\d_]|\0)|[\u3400-\u9fff\uac00-\ud7af]")
_AN_ADDRESS = re.compile(r"\bhttps?://\S+|\bwww\.\S+", re.I)
_LOCKED_BLOCK = re.compile(r"-----BEGIN PGP MESSAGE-----.*?(?:-----END PGP MESSAGE-----|\Z)", re.S)
_LOCKED_EMAIL = re.compile(rb"^content-type:\s*(?:multipart/encrypted|application/(?:x-)?pkcs7-mime)\b", re.I | re.M)
_ITS_FIRST_LINE = re.compile(r"^Version: \d+\s*?$", re.M)
_A_PICTURE = re.compile(r"<img\b[^<>]*|\bbackground(?:-image)?\s{0,9}[:=][^<>;]{0,40}//[^<>;]*", re.I)
# One point by one point: it shows nothing, and is only there to count readers.
_A_DOT = re.compile(r"(?<![\w-])(?:width|height)\s{0,9}[=:]\s{0,9}[\"']?\s{0,9}[0-3](?:px)?(?![\w.%])", re.I)
# A picture written into the email itself. Its letters can hold "//" by chance.
_INSIDE = re.compile(r"\bdata:[^\"'\s)]*", re.I)
_A_SIGNATURE = re.compile(r"\.(?:p7s|asc|sig)$", re.I)


def words_in(text: str) -> bool:
    """Whether a text holds words, and not just the address of a link."""
    text = _AN_ADDRESS.sub(" ", text).replace("\0", " ")
    return bool(_A_WORD.search(text) or
                _A_WORD.search("".join("\0" if unicodedata.category(c).startswith("M") else c for c in text)))


def why(email: ParsedEmail, picture_words: bool) -> str:
    """What kept us from reading this email (outcome.LOCKED and the others), or
    "" when we read words in it or it holds nothing more to read.
    `picture_words` says we read words in a picture that came with it."""
    locked = bool(_LOCKED_EMAIL.search(email.raw))
    # When nothing shows, the parser puts the words there that the page hides.
    shown = "" if email.body_seen == email.body_hidden else email.body_seen
    words = _LOCKED_BLOCK.sub(" ", shown)
    if picture_words or words_in(_ITS_FIRST_LINE.sub(" ", words) if locked else words):
        return ""
    if locked or _LOCKED_BLOCK.search(shown):
        return outcome.LOCKED
    pictures = [tag for page in email.pages for tag in _A_PICTURE.findall(page) if not _A_DOT.search(tag)]
    if any("//" in _INSIDE.sub("", tag) for tag in pictures):
        return outcome.WEB_PICTURE
    if pictures or email.images:
        return outcome.SENT_PICTURE
    return outcome.ONLY_FILE if any(not _A_SIGNATURE.search(file.get("filename") or "") for file in email.attachments) else ""

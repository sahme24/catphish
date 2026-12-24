"""The short part of a message that is shown and given to the AI.

Scams often open with a believable paragraph and put the ask (the phone number
to call, the account to pay) near the end. So a long message is kept as its
opening plus the one passage further down that asks for something.
"""

from __future__ import annotations

import re

OPENING = 600
PASSAGE = 400
GAP = "\n[...]\n"
MAX_CHARS = OPENING + len(GAP) + PASSAGE

# Only this much of a very long message is searched.
_SEARCHED = 20_000

_PHONE = re.compile(r"(?<![\w.])\+?\(?\d{1,4}\)?(?:[ .-]{0,2}\(?\d{2,4}\)?){2,4}(?!\w)")
_MONEY = re.compile(r"(?:[$€£]\s?\d|\b(?:CAD|USD|EUR|GBP|BTC|USDT)\b)")
# What a reader is asked to do or hand over: English first, then the other
# languages with phrase lists in patterns/.
_ASK = re.compile(
    r"(?i)\b(?:call|phone|contact|whatsapp|telegram|reply|respond|click|tap|log ?in|sign ?in|"
    r"verify|confirm|cancel|refund|dispute|transfer|wire|deposit|bank|gift ?cards?|"
    r"password|passcode|code|pin|wallet|invoice|payment|download|attached|"
    r"appelez|contactez|cliquez|connectez|virement|banque|"
    r"llame|llamar|contacte|haga clic|transferencia|banco|"
    r"ligue|clique|transferência|chiami|clicca|bonifico|"
    r"anrufen|klicken|überweisung|bestätigen)\b")


def start_and_end(items, most: int):
    """All of a text or a list or, when it is longer than `most`, its start and
    its end. A scam is at one of them, and nobody reads that far in between."""
    if len(items) <= most:
        return items
    between = "\n" if isinstance(items, str) else type(items)()
    return items[:most - most // 4] + between + items[-(most // 4):]


def excerpt(text: str) -> str:
    """The opening of `text` and, when it is long, its most telling passage."""
    if len(text) <= MAX_CHARS:
        return text
    rest = text[OPENING:_SEARCHED]
    # (where, how much it tells). A phone number is what most fake receipts
    # live on, and almost no words around it look like a scam.
    marks = [(m.start(), 3) for m in _PHONE.finditer(rest)]
    marks += [(m.start(), 1) for m in _ASK.finditer(rest)]
    marks += [(m.start(), 1) for m in _MONEY.finditer(rest)]
    if not marks:
        return text[:OPENING]
    marks.sort()
    best, best_sum, first, total = 0, 0, 0, 0
    for last, (at, worth) in enumerate(marks):
        total += worth
        while at - marks[first][0] > PASSAGE * 3 // 4:
            total -= marks[first][1]
            first += 1
        if total > best_sum:
            best, best_sum = first, total
    start = max(0, marks[best][0] - PASSAGE // 5)
    # Begin at a whole word.
    if start and (space := re.search(r"\s", rest[start:start + 40])):
        start += space.end()
    passage = rest[start:start + PASSAGE].strip()
    return text[:OPENING] + (GAP if start else "") + passage

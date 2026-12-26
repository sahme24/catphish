"""Every rule has to stay quick on long and odd text."""

from __future__ import annotations

import importlib
import pathlib
import pkgutil
import re
import time

import pytest

import threadline

_ODD = ("0-", "a", "a.", "1,", " ", "\n", "<", '"', "a@b.", "your ")
# These only ever read a short piece of a message, or words we wrote ourselves.
_SHORT_INPUT = {"clickfix._REMOTE", "friendly._EMAIL_LINES", "htmltext._LINES", "mail_offers._RANDOM", "ocr._HAS_DOMAIN",
                "stories._DAY_PAY", "text_sender._SPEAKS", "wording._DASH", "wording._QUOTED"}


def _calls(source: str) -> dict[str, set[str]]:
    """What a source does with every name in it: {"_LINK": {"search", "sub"}}."""
    calls: dict[str, set[str]] = {}
    for name, done in re.findall(r"\b(\w+)\.(\w+)\(", source):
        calls.setdefault(name, set()).add(done)
    return calls


# Read once for all rules, each module by itself and then all of them together.
_CALLS = {path.stem: _calls(path.read_text()) for path in pathlib.Path(threadline.__file__).parent.glob("*.py")}
_ANYWHERE: dict[str, set[str]] = {}
for _module in _CALLS.values():
    for _name, _done in _module.items():
        _ANYWHERE.setdefault(_name, set()).update(_done)


def _patterns(value, name):
    if isinstance(value, re.Pattern):
        yield name, value
    elif isinstance(value, (dict, tuple, list, set, frozenset)):
        for part in (value.items() if isinstance(value, dict) else value):
            yield from _patterns(part, name)


def _how_used(module: str, name: str) -> str:
    """"match" for a rule that only looks at the start of a text, else "search"."""
    for calls in (_CALLS[module], _ANYWHERE):
        if uses := calls.get(name):
            return "match" if uses <= {"match", "fullmatch"} else "search"
    return "search"


def _seconds(look, text) -> float:
    started = time.process_time()
    look(text)
    return time.process_time() - started


def _gets_stuck(look, odd, size: int = 2000) -> bool:
    """Four times the text should take four times as long. For a rule that gets
    stuck it is sixteen times. Three tries, as the computer may be busy."""
    long, short = (odd * size)[:size], (odd * size)[:size // 4]
    return all(_seconds(look, long) > max(0.01, 9 * _seconds(look, short)) for _ in range(3))


@pytest.mark.parametrize("module", sorted(m.name for m in pkgutil.iter_modules(threadline.__path__) if not m.name.startswith("__")))
def test_no_rule_gets_stuck_on_long_odd_text(module):
    stuck = set()
    for name, value in vars(importlib.import_module(f"threadline.{module}")).items():
        for where, pattern in _patterns(value, f"{module}.{name}"):
            if where not in _SHORT_INPUT:
                look = getattr(pattern, _how_used(module, name))
                stuck.update((where, odd) for odd in _ODD
                             if _gets_stuck(look, odd.encode() if isinstance(pattern.pattern, bytes) else odd))
    assert not stuck

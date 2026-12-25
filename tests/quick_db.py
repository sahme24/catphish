"""A test's database doesn't have to survive a power cut, so it needn't wait for the disk."""

from types import CodeType

from threadline import db

_AT_ONCE = {"Thread", "ThreadPoolExecutor", "Barrier", "gather", "create_task", "to_thread"}


def _names(code: CodeType) -> set[str]:
    """Every name a function uses, the functions inside it included."""
    inside = (_names(part) for part in code.co_consts if isinstance(part, CodeType))
    return set(code.co_names).union(*inside)


def _several_at_once(function, seen: set[str]) -> bool:
    """Whether a test, or a helper in its file, does several things at the same time."""
    names = _names(function.__code__)
    if names & _AT_ONCE:
        return True
    helpers = {name: function.__globals__.get(name) for name in names - seen}
    seen |= names
    return any(_several_at_once(helper, seen) for helper in helpers.values()
               if hasattr(helper, "__code__") and helper.__module__ == function.__module__)


def no_disk_wait(monkeypatch, request):
    """Every connection the app opens in this test writes without that wait. What is written,
    locked, wiped or taken back stays the same. A test that does several things at once keeps
    the wait: without it they rarely meet, and a missing lock wouldn't show."""
    if _several_at_once(request.function, set()):
        return
    real = db._connect

    def connect(*args, **kwargs):
        conn = real(*args, **kwargs)
        conn.execute("PRAGMA synchronous = OFF")
        return conn

    monkeypatch.setattr(db, "_connect", connect)

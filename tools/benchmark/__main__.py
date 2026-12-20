"""The real-world benchmark, and the older labelled-folder benchmark.

    python -m tools.benchmark fetch [--lists]     # download the public collections
    python -m tools.benchmark prepare [--known F] [--built-from F]
    python -m tools.benchmark run [--workers 3]   # offline, every part on and each one off
    python -m tools.benchmark online --max-usd 0.50 [--limit 200]
    python -m tools.benchmark report              # tables for docs/benchmark.md

    python -m tools.benchmark CORPUS [--online]   # your own phish/ and legit/ folders

Everything is stored in --data (default .benchmark-data/, which git and Docker
ignore). See docs/benchmark.md.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMMANDS = ("fetch", "prepare", "run", "online", "report")


def _data(argv: list[str]) -> Path:
    if "--data" in argv:
        return Path(argv[argv.index("--data") + 1])
    return ROOT / ".benchmark-data"


def fetch_lists(data: Path) -> None:
    """Today's copies of the public scam lists, for the offline run. Only the
    lists are downloaded; no address in them is ever opened."""
    os.environ["REPORTIT_DB_PATH"] = str((data / "lists" / "threadline.db").resolve())
    (data / "lists").mkdir(parents=True, exist_ok=True)
    from threadline import feeds
    for source in feeds.SOURCES:
        ok = feeds.refresh(source)
        print(f"{source.key}: {'saved' if ok else 'failed'}", file=sys.stderr)


def main(argv: list[str] | None = None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in COMMANDS:
        from .labelled import main as labelled
        before, sys.argv = sys.argv, [sys.argv[0], *argv]
        try:
            labelled()
        finally:
            sys.argv = before
        return
    command, rest = argv[0], argv[1:]
    if command == "fetch":
        from .fetch import fetch
        fetch(_data(rest))
        if "--lists" in rest:
            fetch_lists(_data(rest))
    elif command == "prepare":
        # Its own `python -I` process: nothing in the downloads or the current
        # folder can be imported while untrusted files are read.
        done = subprocess.run([sys.executable, "-I", str(Path(__file__).with_name("prepare.py")), *rest],
                              cwd=ROOT)
        sys.exit(done.returncode)
    elif command == "run":
        from .run import main as run
        run(rest)
    elif command == "online":
        from .online import main as online
        online(rest)
    elif command == "report":
        from .report import main as report
        report(rest)


if __name__ == "__main__":
    main()

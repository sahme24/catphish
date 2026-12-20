"""Download the public collections in sources.py into the data folder.

    python -m tools.benchmark fetch [--data .benchmark-data]

Each file goes to DATA/downloads/ and must match its pinned SHA-256, or it is
deleted and the run stops. The files are untrusted: nothing in them is ever run,
opened or extracted to disk. Only prepare.py reads them, in a separate
`python -I` process.
"""

from __future__ import annotations

import hashlib
import sys
import urllib.request
from pathlib import Path

try:
    from .sources import DOWNLOADS
except ImportError:     # run as a plain script
    from sources import DOWNLOADS

MAX_BYTES = 100_000_000
_HEADERS = {"User-Agent": "catphish-benchmark-fetch/1.0"}


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def fetch(data: Path, quiet: bool = False) -> list[Path]:
    folder = data / "downloads"
    folder.mkdir(parents=True, exist_ok=True)
    done = []
    for item in DOWNLOADS:
        path = folder / item.name
        if path.exists() and sha256_of(path) == item.sha256:
            done.append(path)
            continue
        part = path.with_suffix(path.suffix + ".part")
        request = urllib.request.Request(item.url, headers=_HEADERS)
        with urllib.request.urlopen(request, timeout=120) as response, part.open("wb") as out:
            got = 0
            for block in iter(lambda: response.read(1 << 20), b""):
                got += len(block)
                if got > MAX_BYTES:
                    raise SystemExit(f"{item.name}: larger than {MAX_BYTES} bytes, stopped")
                out.write(block)
        found = sha256_of(part)
        if found != item.sha256:
            part.unlink()
            raise SystemExit(f"{item.name}: SHA-256 {found} does not match the pinned "
                             f"{item.sha256}. The file changed upstream; nothing was kept.")
        part.replace(path)
        if not quiet:
            print(f"fetched {item.name}", file=sys.stderr)
        done.append(path)
    return done

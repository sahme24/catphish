"""Share the test files out so every part of the checks takes about as long.

    python .github/test_parts.py 2 4             # the files of part 2 of 4, slowest first
    python .github/test_parts.py --update A.xml  # new times from the "test-times" files of a run

Every test file is in exactly one part. A file with no time yet counts as an
average one, so a new test always runs.
"""
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TIMES = Path(__file__).with_name("test_times.json")
CASE = re.compile(r'<testcase classname="([\w.]+)" name="[^"]*" time="([\d.]+)"')


def test_files() -> list[str]:
    return sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "tests").rglob("test_*.py"))


def share_out(files: list[str], times: dict[str, float], parts: int) -> list[list[str]]:
    average = sum(times.values()) / len(times) if times else 1.0
    cost = {f: times.get(f, average) for f in files}
    shares: list[list[str]] = [[] for _ in range(parts)]
    totals = [0.0] * parts
    for f in sorted(files, key=lambda f: (-cost[f], f)):
        lightest = totals.index(min(totals))
        shares[lightest].append(f)
        totals[lightest] += cost[f]
    return shares


def read_times(reports: list[str]) -> dict[str, float]:
    by_module = {f.removesuffix(".py").replace("/", "."): f for f in test_files()}
    times: defaultdict[str, float] = defaultdict(float)
    for report in reports:
        for name, seconds in CASE.findall(Path(report).read_text(encoding="utf-8")):
            while name and name not in by_module:   # a test class sits below its module
                name = name.rpartition(".")[0]
            if name:
                times[by_module[name]] += float(seconds)
    return {f: round(t, 1) for f, t in sorted(times.items())}


if __name__ == "__main__":
    if sys.argv[1] == "--update":
        TIMES.write_text(json.dumps(read_times(sys.argv[2:]), indent=1) + "\n")
    else:
        part, parts = int(sys.argv[1]), int(sys.argv[2])
        print("\n".join(share_out(test_files(), json.loads(TIMES.read_text()), parts)[part - 1]))

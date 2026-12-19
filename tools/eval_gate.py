"""The held-out eval gate: proof that a change did not make CatPhish worse.

    python tools/eval_gate.py                    # run the gate, exit 1 if it fails
    python tools/eval_gate.py --repeat 5         # steadier timing numbers
    python tools/eval_gate.py --json             # the same, as JSON on stdout
    python tools/eval_gate.py --check-diff origin/main
                                                 # is this branch allowed to merge alone?

It runs the built-in rules on tests/holdout/manifest.jsonl with no AI, no
network and no browser, and compares with tests/holdout/baseline.json:

- scam recall may not drop, and no scam caught at the baseline may be missed;
- ordinary messages flagged may rise by at most FLAGGED_TOLERANCE;
- the time per message is reported, never judged (machines differ).

The set and the baseline are frozen. If either changes, the gate fails until the
owner writes a new baseline (`--write-baseline`). See tests/holdout/README.md.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOLDOUT = ROOT / "tests" / "holdout"
MANIFEST = HOLDOUT / "manifest.jsonl"
BASELINE = HOLDOUT / "baseline.json"

# How many more ordinary messages may be flagged than at the baseline. Never
# raise this to let a change through.
FLAGGED_TOLERANCE = 1

# A branch that touches these can't merge without the owner: they are the gate.
# tests/gate/results.json is left out on purpose: test_gate.py itself stops a
# rewrite of it from hiding a weaker result.
PROTECTED = ("tests/holdout/", "tools/eval_gate.py", "tests/test_eval_gate.py",
             "tests/test_gate.py", "tests/gate/scam_texts.txt", "tests/gate/ordinary_texts.txt",
             "tests/gate/ai_review.json", "tests/conftest.py", ".github/")


class NetworkUsed(RuntimeError):
    pass


@contextlib.contextmanager
def no_network():
    """The gate is offline. Any connection attempt is refused and counted, so it
    fails the gate even if the code catches the error and carries on."""
    attempts = []

    def refuse(*args, **kwargs):
        attempts.append(repr(args[:2])[:120])
        raise NetworkUsed(f"network call during the eval gate: {args[:1]}")
    saved = (socket.socket.connect, socket.socket.connect_ex, socket.create_connection,
             socket.getaddrinfo)
    socket.socket.connect = socket.socket.connect_ex = refuse
    socket.create_connection = socket.getaddrinfo = refuse
    try:
        yield attempts
    finally:
        (socket.socket.connect, socket.socket.connect_ex, socket.create_connection,
         socket.getaddrinfo) = saved


def load_manifest(path: Path = MANIFEST) -> tuple[list[dict], str]:
    data = path.read_bytes()
    rows = [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]
    for row in rows:
        if hashlib.sha256(row["text"].encode()).hexdigest() != row["sha256"]:
            raise SystemExit(f"eval gate: {row['id']} no longer matches its sha256")
        if row["label"] not in ("scam", "legit") or row["channel"] not in ("email", "sms"):
            raise SystemExit(f"eval gate: {row['id']} has a bad label or channel")
    return rows, hashlib.sha256(data).hexdigest()


def run(rows: list[dict], repeat: int = 1) -> dict:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT

    saved = {k: os.environ.get(k) for k in ("REPORTIT_SCAM_LISTS", "REPORTIT_SANDBOX")}
    os.environ.update(dict.fromkeys(saved, "off"))  # no list downloads, no browser
    try:
        with no_network() as attempts:
            results = _measure(rows, repeat)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    summary = summarise(results, {"suspicious_at": SUSPICIOUS_AT, "malicious_at": MALICIOUS_AT})
    summary["network_attempts"] = attempts
    return summary


def _measure(rows: list[dict], repeat: int) -> dict:
    from threadline.scanner import SUSPICIOUS_AT, scan
    from threadline.sms import scan_sms

    def check(row):
        if row["channel"] == "email":
            return scan(row["text"], offline=True)
        return scan_sms(row["text"], "", offline=True)

    for row in rows[:3]:  # warm up imports and caches so the first sample isn't timed cold
        check(row)
    results = {}
    for row in rows:
        times = []
        for _ in range(max(1, repeat)):
            started = time.perf_counter()
            case = check(row)
            times.append((time.perf_counter() - started) * 1000)
        results[row["id"]] = {"label": row["label"], "score": case.score,
                              "flagged": case.score >= SUSPICIOUS_AT, "ms": min(times)}
    return results


def summarise(results: dict, thresholds: dict) -> dict:
    scams = {k: v for k, v in results.items() if v["label"] == "scam"}
    legit = {k: v for k, v in results.items() if v["label"] == "legit"}
    times = sorted(v["ms"] for v in results.values())
    p95 = times[min(len(times) - 1, int(round(0.95 * (len(times) - 1))))]
    return {
        "thresholds": thresholds,
        "scams": len(scams), "legit": len(legit),
        "scams_caught": sorted(k for k, v in scams.items() if v["flagged"]),
        "scams_missed": sorted(k for k, v in scams.items() if not v["flagged"]),
        "legit_flagged": sorted(k for k, v in legit.items() if v["flagged"]),
        "recall": round(sum(v["flagged"] for v in scams.values()) / max(1, len(scams)), 4),
        "false_positive_rate": round(sum(v["flagged"] for v in legit.values()) / max(1, len(legit)), 4),
        "ms_median": round(statistics.median(times), 3),
        "ms_p95": round(p95, 3),
        "ms_total": round(sum(times), 1),
    }


def judge(now: dict, base: dict, manifest_sha: str) -> list[str]:
    """Every reason the gate fails. Empty means it passes."""
    problems = []
    if now.get("network_attempts"):
        problems.append(f"tried to use the network: {now['network_attempts'][:3]}")
    if base.get("manifest_sha256") != manifest_sha:
        problems.append("the held-out set changed since the baseline; only the owner may re-baseline")
    if now["thresholds"] != base["thresholds"]:
        problems.append(f"verdict thresholds moved {base['thresholds']} -> {now['thresholds']}; "
                        "only the owner may re-baseline")
    if (now["scams"], now["legit"]) != (base["scams"], base["legit"]):
        problems.append("sample counts differ from the baseline")
    if now["recall"] < base["recall"]:
        problems.append(f"scam recall dropped: {base['recall']} -> {now['recall']}")
    lost = sorted(set(base["scams_caught"]) - set(now["scams_caught"]))
    if lost:
        problems.append(f"scams caught at the baseline are now missed: {lost}")
    limit = len(base["legit_flagged"]) + FLAGGED_TOLERANCE
    if len(now["legit_flagged"]) > limit:
        problems.append(f"ordinary messages flagged: {len(now['legit_flagged'])}, limit {limit}: "
                        f"{now['legit_flagged']}")
    return problems


def report(now: dict, base: dict | None) -> str:
    def line(name, key, fmt="{}"):
        value = fmt.format(now[key])
        was = f" (baseline {fmt.format(base[key])})" if base else ""
        return f"  {name:<24}{value}{was}"
    caught = len(now["scams_caught"])
    flagged = len(now["legit_flagged"])
    return "\n".join([
        f"held-out eval: {now['scams']} scams, {now['legit']} ordinary",
        f"  scams caught            {caught}/{now['scams']}",
        line("scam recall", "recall", "{:.1%}"),
        f"  ordinary flagged        {flagged}/{now['legit']}",
        line("false positive rate", "false_positive_rate", "{:.1%}"),
        line("ms per message, median", "ms_median", "{:.2f}"),
        line("ms per message, p95", "ms_p95", "{:.2f}"),
        line("ms for the whole set", "ms_total", "{:.1f}"),
    ])


def _headline(numbers: dict) -> dict:
    return {"scam_recall": numbers["recall"], "legit_fpr": numbers["false_positive_rate"],
            "p50_ms": numbers["ms_median"], "p95_ms": numbers["ms_p95"],
            "scams": numbers["scams"], "legit": numbers["legit"],
            "scams_missed": numbers["scams_missed"], "legit_flagged": numbers["legit_flagged"]}


def as_json(now: dict, base: dict, problems: list[str]) -> dict:
    return {**_headline(now), "ms_total": now["ms_total"],
            "network_attempts": now.get("network_attempts", []),
            "baseline": _headline(base), "flagged_tolerance": FLAGGED_TOLERANCE,
            "pass": not problems, "reasons": problems}


# --- --check-diff: can this branch merge without the owner? --------------------

_WORD = re.compile(r"[a-z0-9]+(?:[.'@-][a-z0-9]+)*")
_TOKEN = re.compile(r"(?:https?://)?[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/\S*)?|\+?\d[\d ()-]{7,}\d")
SHINGLE = 6


def _words(text: str) -> list[str]:
    return _WORD.findall(text.lower())


def _fingerprints(text: str) -> set[str]:
    """Distinctive pieces of a sample: its links, numbers and every 6-word run."""
    words = _words(text)
    marks = {" ".join(words[i:i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)}
    tokens = {t.strip().rstrip(".,") for t in _TOKEN.findall(text.lower())}
    tokens |= {t.split("://")[-1].split("/")[0] for t in tokens}  # the site on its own
    marks |= {t for t in tokens if len(t) >= 8}
    return marks


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True,
                          text=True, encoding="utf-8", errors="replace").stdout


def check_diff(base_ref: str, rows: list[dict]) -> list[str]:
    """Reasons this branch needs the owner. It fails on any change to the gate
    itself, and on added code or tests that copy held-out samples."""
    merge_base = _git("merge-base", base_ref, "HEAD").strip()
    changed = [p for p in _git("diff", "--name-only", merge_base, "HEAD").splitlines() if p]
    problems = [f"touches the gate: {p}" for p in changed if p.startswith(PROTECTED)]

    # What the rest of the repo already said before this branch: those pieces
    # can't count as leaks.
    known = set()
    for path in _git("ls-tree", "-r", "--name-only", merge_base).splitlines():
        if path.startswith("tests/holdout/") or not path.endswith((".py", ".txt", ".json", ".md", ".js", ".eml")):
            continue
        try:
            body = _git("show", f"{merge_base}:{path}").lower()
        except subprocess.CalledProcessError:
            continue
        known.add(body)
        known.add(" ".join(_words(body)))
    corpus = "\n".join(known)
    marks = set()
    for row in rows:
        marks |= {m for m in _fingerprints(row["text"]) if m not in corpus}

    added = []
    for line in _git("diff", "-U0", merge_base, "HEAD", "--", ".", ":(exclude)tests/holdout").splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    text = "\n".join(added)
    flat = " ".join(_words(text))
    leaks = sorted(m for m in marks if m in flat or m in text.lower())
    if leaks:
        problems.append(f"copies held-out samples ({len(leaks)} pieces), e.g. {leaks[:3]}")
    tests = _git("diff", "-U0", merge_base, "HEAD", "--", "tests").splitlines()
    checks = re.compile(r"^[+-]\s*(?:def test_|assert\b|@pytest\.mark\.parametrize)")
    net = sum((1 if ln[0] == "+" else -1) for ln in tests
              if checks.match(ln) and not ln.startswith(("+++", "---")))
    if net < 0:
        problems.append(f"removes tests or asserts (net {net})")
    code = [p for p in changed if p.startswith(("threadline/", "app.py", "catphish_mcp.py"))]
    if code:
        mentions = [m for m in ("holdout", "eval_gate", "manifest.jsonl")
                    if any(m in line.lower() for line in _git("diff", merge_base, "HEAD", "--", *code).splitlines()
                           if line.startswith("+"))]
        if mentions:
            problems.append(f"product code mentions the gate: {mentions}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--repeat", type=int, default=1, help="time each message N times, keep the fastest")
    parser.add_argument("--json", action="store_true",
                        help="print JSON instead of text (same exit code)")
    parser.add_argument("--write-baseline", action="store_true",
                        help="owner only: record today's numbers as the new floor")
    parser.add_argument("--check-diff", metavar="BASE",
                        help="fail if this branch changes the gate or copies held-out samples")
    args = parser.parse_args(argv)

    rows, manifest_sha = load_manifest()
    if args.check_diff:
        problems = check_diff(args.check_diff, rows)
        for problem in problems:
            print(f"NEEDS OWNER: {problem}")
        print("diff check: " + ("FAIL" if problems else "pass"))
        return 1 if problems else 0

    now = run(rows, args.repeat)
    if args.write_baseline:
        BASELINE.write_text(json.dumps({"manifest_sha256": manifest_sha, **now}, indent=1) + "\n",
                            encoding="utf-8")
        print(report(now, None))
        print(f"baseline written to {BASELINE.relative_to(ROOT)}")
        return 0
    base = json.loads(BASELINE.read_text(encoding="utf-8"))
    problems = judge(now, base, manifest_sha)
    if args.json:
        print(json.dumps(as_json(now, base, problems), indent=1))
        return 1 if problems else 0
    print(report(now, base))
    for problem in problems:
        print(f"FAIL: {problem}")
    print("eval gate: " + ("FAIL" if problems else "pass"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

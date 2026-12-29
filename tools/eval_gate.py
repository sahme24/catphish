"""The held-out eval gate: proof that a change did not make CatPhish worse.

    python tools/eval_gate.py                    # run the gate, exit 1 if it fails
    python tools/eval_gate.py --repeat 5         # steadier timing numbers
    python tools/eval_gate.py --json             # the same, as JSON on stdout
    python tools/eval_gate.py --check-diff origin/main
                                                 # may this branch merge without the owner?

To judge someone else's branch, run the gate from a trusted checkout of main and
point it at the branch, so the branch can't change the gate that judges it:

    python -I MAIN/tools/eval_gate.py --code BRANCH_CHECKOUT
    python -I MAIN/tools/eval_gate.py --code BRANCH_CHECKOUT --check-diff origin/main

The held-out set and the baseline always come from the checkout this file is in.
The rules come from --code. They run in a separate Python process with no
network, no scam-list downloads and no browser, and only their scores come back.
The gate then compares with tests/holdout/baseline.json:

- scam recall may not drop, and no scam caught at the baseline may be missed or
  get a weaker verdict;
- ordinary messages flagged may rise by at most FLAGGED_TOLERANCE;
- the time per message is reported, never judged (machines differ).

The set and the baseline are frozen. If either changes, the gate fails until the
owner writes a new baseline (`--write-baseline`). See tests/holdout/README.md.
"""

from __future__ import annotations

import argparse
import ast
import functools
import hashlib
import importlib.machinery
import json
import re
import secrets
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOLDOUT = ROOT / "tests" / "holdout"
MANIFEST = HOLDOUT / "manifest.jsonl"
BASELINE = HOLDOUT / "baseline.json"

# How many more ordinary messages may be flagged than at the baseline. Never
# raise this to let a change through.
FLAGGED_TOLERANCE = 1

# A branch that touches these can't merge without the owner: they are the gate,
# or they decide which tests run. tests/gate/results.json is left out on
# purpose: test_gate.py itself stops a rewrite of it from hiding a weaker result.
PROTECTED = ("tests/holdout/", "tools/", ".github/", "tests/test_gate.py", "tests/test_eval_gate.py",
             "tests/gate/scam_texts.txt", "tests/gate/ordinary_texts.txt", "tests/gate/ai_review.json",
             "tests/gate/ai_answers.json", "tests/gate/ai_samples.json", "tests/test_ai_gate.py")
PROTECTED_NAMES = ("conftest.py", "pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml", "pyproject.toml", "setup.cfg", "tox.ini",
                   ".gitattributes", "sitecustomize.py", "usercustomize.py")

# Product code that looks at how it is being run, reaches into the process,
# recognises messages by hash, or names the gate, needs the owner. The rules
# can always lie about their own scores, so this list only raises the cost.
SUSPECT_CODE = re.compile(
    r"sys\.argv|__main__|sys\.modules|_getframe|\binspect\b|extract_stack|\bbuiltins\b|"
    r"\batexit\b|os\._exit|SystemExit|\bsocket\b|\bgc\b|ctypes|importlib|__import__|"
    r"\bexec\(|\beval\(|\bcompile\(|\bprint\(|sys\.std|os\.environ|getenv|hashlib|"
    r"REPORTIT_|hold\W{0,4}out|eval\W{0,4}gate|manifest\.jsonl|['\"][0-9a-f]{12,}['\"]", re.I)
SKIPS_TESTS = re.compile(r"\bskip|xfail|deselect|collect_ignore|importorskip|addopts", re.I)

# Runs in its own process with `python -I`, so nothing in the branch can reach
# the judging code. The nonce arrives on stdin before the branch's code loads.
WORKER = r'''
import json, os, socket, statistics, sys, time
job = json.loads(sys.stdin.read())
nonce, rows = job["nonce"], job["rows"]
os.environ["REPORTIT_SCAM_LISTS"] = "off"
os.environ["REPORTIT_SANDBOX"] = "off"
attempts = []
def refuse(*args, **kwargs):
    attempts.append(repr(args[:2])[:120])
    raise OSError("eval gate: no network")
socket.socket.connect = socket.socket.connect_ex = refuse
socket.create_connection = socket.getaddrinfo = refuse
sys.path.insert(0, os.getcwd())
started = time.perf_counter()
from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT, scan
from threadline.sms import scan_sms
import_ms = (time.perf_counter() - started) * 1000
scan("From: a@warm-up.example\nSubject: hi\n\nSee you at noon.\n", offline=True)
scan_sms("See you at noon.", "", offline=True)
scores = {}
for row in rows:
    started = time.perf_counter()
    if row["channel"] == "email":
        case = scan(row["text"], offline=True)
    else:
        case = scan_sms(row["text"], "", offline=True)
    scores[row["id"]] = [case.score, (time.perf_counter() - started) * 1000]
print(nonce + json.dumps({"scores": scores, "attempts": attempts, "import_ms": import_ms,
                          "thresholds": {"suspicious_at": SUSPICIOUS_AT, "malicious_at": MALICIOUS_AT}}))
'''


class GateError(RuntimeError):
    pass


def load_manifest(path: Path = MANIFEST) -> tuple[list[dict], str]:
    data = path.read_bytes()
    rows = [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]
    for row in rows:
        if hashlib.sha256(row["text"].encode()).hexdigest() != row["sha256"]:
            raise SystemExit(f"eval gate: {row['id']} no longer matches its sha256")
        if row["label"] not in ("scam", "legit") or row["channel"] not in ("email", "sms"):
            raise SystemExit(f"eval gate: {row['id']} has a bad label or channel")
    return rows, hashlib.sha256(data).hexdigest()


def _score_once(rows: list[dict], code: Path) -> dict:
    nonce = "EVAL-GATE-" + secrets.token_hex(16) + " "
    job = json.dumps({"nonce": nonce, "rows": [{k: r[k] for k in ("id", "channel", "text")} for r in rows]})
    done = subprocess.run([sys.executable, "-I", "-c", WORKER], input=job, cwd=code, timeout=600,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    lines = [ln for ln in done.stdout.splitlines() if ln.startswith(nonce)]
    if done.returncode != 0 or len(lines) != 1:
        tail = (done.stderr or done.stdout).strip().splitlines()[-3:]
        raise GateError(f"the scan process did not report cleanly (exit {done.returncode}): {tail}")
    result = json.loads(lines[0][len(nonce):])
    if set(result["scores"]) != {r["id"] for r in rows}:
        raise GateError("the scan process reported different messages than it was given")
    return result


def run(rows: list[dict], repeat: int = 1, code: Path = ROOT) -> dict:
    """Score every row in `repeat` fresh processes. Each message is scanned
    once per process, so a cache can't make a repeat look faster."""
    runs = [_score_once(rows, code) for _ in range(max(1, repeat))]
    first = runs[0]
    for other in runs[1:]:
        if {k: v[0] for k, v in other["scores"].items()} != {k: v[0] for k, v in first["scores"].items()}:
            raise GateError("scores changed between runs of the same code")
    results = {row["id"]: {"label": row["label"], "score": first["scores"][row["id"]][0],
                           "ms": statistics.median(r["scores"][row["id"]][1] for r in runs)}
               for row in rows}
    summary = summarise(results, first["thresholds"])
    summary["import_ms"] = round(statistics.median(r["import_ms"] for r in runs), 1)
    summary["network_attempts"] = sorted({a for r in runs for a in r["attempts"]})
    return summary


def _band(score: int, thresholds: dict) -> int:
    return (score >= thresholds["suspicious_at"]) + (score >= thresholds["malicious_at"])


def summarise(results: dict, thresholds: dict) -> dict:
    for value in results.values():
        value["flagged"] = value["score"] >= thresholds["suspicious_at"]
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
        "scores": {k: results[k]["score"] for k in sorted(results)},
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
    weaker = sorted(k for k in base["scams_caught"] if k not in lost and k in now.get("scores", {})
                    and _band(now["scores"][k], now["thresholds"]) < _band(base["scores"][k], base["thresholds"]))
    if weaker:
        problems.append(f"scams now get a weaker verdict than at the baseline: {weaker}")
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
    return "\n".join([
        f"held-out eval: {now['scams']} scams, {now['legit']} ordinary",
        f"  scams caught            {len(now['scams_caught'])}/{now['scams']}",
        line("scam recall", "recall", "{:.1%}"),
        f"  ordinary flagged        {len(now['legit_flagged'])}/{now['legit']}",
        line("false positive rate", "false_positive_rate", "{:.1%}"),
        line("ms per message, median", "ms_median", "{:.2f}"),
        line("ms per message, p95", "ms_p95", "{:.2f}"),
        line("ms for the whole set", "ms_total", "{:.1f}"),
        line("ms to load the rules", "import_ms", "{:.0f}"),
    ])


def _headline(numbers: dict) -> dict:
    return {"scam_recall": numbers["recall"], "legit_fpr": numbers["false_positive_rate"],
            "p50_ms": numbers["ms_median"], "p95_ms": numbers["ms_p95"],
            "import_ms": numbers.get("import_ms"),
            "scams": numbers["scams"], "legit": numbers["legit"],
            "scams_missed": numbers["scams_missed"], "legit_flagged": numbers["legit_flagged"]}


def as_json(now: dict | None, base: dict, problems: list[str]) -> dict:
    head = _headline(now) if now else {}
    extra = {"ms_total": now["ms_total"], "network_attempts": now.get("network_attempts", [])} if now else {}
    return {**head, **extra, "baseline": _headline(base), "flagged_tolerance": FLAGGED_TOLERANCE,
            "pass": not problems, "reasons": problems}


# --- --check-diff: can this branch merge without the owner? --------------------

_WORD = re.compile(r"[a-z0-9]+(?:[.'@-][a-z0-9]+)*")
_TOKEN = re.compile(r"(?:https?://)?[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/\S*)?|\+?\d[\d ()-]{7,}\d")
SHINGLE = 6


def _words(text: str) -> list[str]:
    return _WORD.findall(text.lower())


def _fingerprints(text: str) -> set[str]:
    """Distinctive pieces of a sample: its links, sites, numbers and every 6-word run."""
    words = _words(text)
    marks = {" ".join(words[i:i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)}
    tokens = {t.strip().rstrip(".,") for t in _TOKEN.findall(text.lower())}
    tokens |= {t.split("://")[-1].split("/")[0] for t in tokens}  # the site on its own
    return marks | {t for t in tokens if len(t) >= 8}


def _git(code: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=code, check=True,
                          capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def _changes(code: Path, merge_base: str) -> list[tuple[str, str, str]]:
    """(status, new mode, path) for every changed path. Renames count as a
    delete and an add, so both names are checked."""
    out = _git(code, "diff", "--raw", "--no-renames", "-z", merge_base, "HEAD").split("\0")
    changes = []
    for meta, path in zip(out[0::2], out[1::2]):
        if meta.startswith(":"):
            parts = meta[1:].split()
            changes.append((parts[4], parts[1], path))
    return changes


# Python looks in the repo and in tests/ before the libraries, so a new file there can
# load in place of one, or fill in for one that isn't installed.
OUR_NAMES = {"app", "threadline", "catphish_mcp", "pytest", "_pytest", "pluggy", "requests", "anthropic", "fastapi"}
LIBRARIES = ("pytest", "requests", "anthropic", "fastapi")    # the check needs to see them
# These names are fine: Python (3.11 and newer) has them inside itself, so it never loads a file
# in their place. Others, like math, are inside it on some computers only.
NEVER_A_FILE = set("""
    atexit builtins errno faulthandler gc itertools marshal posix pwd sys time
    _abc _ast _codecs _collections _functools _imp _io _locale _operator _signal _sre _stat _string
    _symtable _thread _tokenize _tracemalloc _warnings _weakref
    abc codecs genericpath io ntpath os posixpath runpy site stat zipimport
    _collections_abc _frozen_importlib _frozen_importlib_external _sitebuiltins
""".split())
SUFFIXES = sorted(importlib.machinery.all_suffixes(), key=len, reverse=True)
# pytest starts the plugins that a folder like x.dist-info names.
PACKAGE_INFO = re.compile(r"\.(dist-info|egg-info|egg)(/|$)", re.I)


def _module(path: str) -> tuple[str, list[str]] | None:
    """("tests/" or "", the dotted name in parts) of a file Python could import, or None."""
    place = "tests/" if path.startswith("tests/") else ""
    suffix = next((end for end in SUFFIXES if path.endswith(end)), None)
    parts = path[len(place):].removesuffix(suffix or "").split("/")
    if not suffix or any("." in part or not part for part in parts):    # requests.auth.py isn't requests/auth.py
        return None
    return place, parts[:-1] if parts[-1] == "__init__" and len(parts) > 1 else parts


def _library_folders(code: Path) -> list[str]:
    """Where Python finds everything that isn't this repo's own."""
    ours = {folder.resolve() for repo in (ROOT, code, Path.cwd()) for folder in (repo, repo / "tests", repo / "tools")}
    return [p for p in sys.path if p and Path(p).resolve() not in ours]


def _installed(name: str, folders: list[str]) -> str:
    """"library", "shared" (a folder without __init__.py, which Python fills from every place
    it looks, ours first) or ""."""
    if name in OUR_NAMES or name in sys.stdlib_module_names or name in sys.builtin_module_names:
        return "library"
    if importlib.machinery.FrozenImporter.find_spec(name):
        return "library"
    spec = importlib.machinery.PathFinder.find_spec(name, folders)
    return "" if spec is None else "shared" if spec.loader is None or spec.origin is None else "library"


def _imported(text: str) -> set[str]:
    """The top-level names this code tries to import."""
    names = set()
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and not node.level:
            names.add(node.module)
        elif isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant):
            called = getattr(node.func, "attr", getattr(node.func, "id", ""))
            if ("import" in called or called == "find_spec") and isinstance(node.args[0].value, str):
                names.add(node.args[0].value)
    return {name.partition(".")[0] for name in names}


@functools.lru_cache
def _tried(names: frozenset[str], folders: tuple[str, ...]) -> set[str]:
    """Which of `names` some library tries to import, like a faster helper that isn't installed."""
    word = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(names))) + r")\b")
    found = set()
    for file in {file for folder in folders if Path(folder).is_dir() for file in Path(folder).rglob("*.py")}:
        text = file.read_text(encoding="utf-8", errors="replace")
        if not any(name in text for name in names - found):
            continue
        lines = text.split("\n")
        near = "\n".join(line + " " + after for line, after in zip(lines, [*lines[1:], ""])
                         if "import" in line or "find_spec" in line)
        if likely := set(word.findall(near)) - found:
            try:
                found |= likely & _imported(text)
            except (SyntaxError, ValueError):
                found |= likely
    return found


def _taken_names(paths: list[str], already: list[str] = (), code: Path = ROOT) -> list[str]:
    """Those of the new `paths` that could load in place of a library or of a file the repo
    `already` has. A folder without __init__.py never does that to a normal library, so
    tests/email/test_receipts.py is fine."""
    folders = _library_folders(code)
    ours = [module for module in map(_module, already) if module]
    in_use = {parts[0] for _, parts in ours}
    taken, unknown = [], {}
    for path in paths:
        if not (module := _module(path)) or module[1][0] in NEVER_A_FILE:
            continue
        place, parts = module
        kind = _installed(parts[0], folders)
        whole = len(parts) == 1    # name.py or name/__init__.py, so all of that name
        if kind == "shared" or whole and (kind or parts[0] in in_use):
            taken.append(path)
        elif any(there != place and parts == same for there, same in ours):
            taken.append(path)
        elif not kind and parts[0] not in in_use:
            unknown[path] = parts[0]
    tried = _tried(frozenset(unknown.values()), tuple(folders)) if unknown else set()
    return [p for p in paths if p in taken or unknown.get(p) in tried]


def _takes_a_name(path: str) -> bool:
    return bool(_taken_names([path]))


def _added_and_removed(code: Path, merge_base: str, *paths: str) -> tuple[list[str], list[str]]:
    diff = _git(code, "diff", "--no-renames", "-U0", merge_base, "HEAD", "--", *paths).splitlines()
    added = [ln[1:] for ln in diff if ln.startswith("+") and not ln.startswith("+++")]
    removed = [ln[1:] for ln in diff if ln.startswith("-") and not ln.startswith("---")]
    return added, removed


def _weaker_tuning_results(code: Path, merge_base: str) -> list[str]:
    """tests/gate/results.json may be rewritten when scores move, but never to
    accept a weaker verdict for a scam or a warning on ordinary mail."""
    path = "tests/gate/results.json"
    try:
        before = json.loads(_git(code, "show", f"{merge_base}:{path}"))
        after = json.loads(_git(code, "show", f"HEAD:{path}"))
    except (subprocess.CalledProcessError, ValueError):
        return []
    marks = json.loads(BASELINE.read_text(encoding="utf-8"))["thresholds"]
    weaker = [k for k, v in before.get("scam", {}).items()
              if _band(after.get("scam", {}).get(k, 0), marks) < _band(v, marks)]
    weaker += [k for k, v in after.get("ordinary", {}).items()
               if _band(v, marks) > _band(before.get("ordinary", {}).get(k, 0), marks)]
    return [f"the tuning gate's results got weaker for {len(weaker)} messages"] if weaker else []


def check_diff(base_ref: str, rows: list[dict], code: Path = ROOT) -> list[str]:
    """Reasons this branch needs the owner. Run it from a trusted checkout."""
    merge_base = _git(code, "merge-base", base_ref, "HEAD").strip()
    changes = _changes(code, merge_base)
    paths = [p for _, _, p in changes]
    problems = [f"touches the gate or test setup: {p}" for p in paths
                if p.startswith(PROTECTED) or p.rsplit("/", 1)[-1] in PROTECTED_NAMES or p.endswith(".pth")
                or PACKAGE_INFO.search(p)]
    base_files = _git(code, "ls-tree", "-r", "--name-only", "-z", merge_base).split("\0")
    new = [p for st, _, p in changes if st == "A" and _module(p)]
    problems += [f"takes the name of something the tests load: {p}" for p in _taken_names(new, base_files, code)]
    folders = _library_folders(code)
    missing = [name for name in LIBRARIES if not importlib.machinery.PathFinder.find_spec(name, folders)]
    if new and missing:
        problems.append(f"can't check the new files' names: this Python has no {', '.join(missing)}. "
                        "Run it with the project's own Python")
    problems += [f"adds a link (symlink): {p}" for _, mode, p in changes if mode == "120000"]
    numstat = _git(code, "diff", "--no-renames", "--numstat", "-z", merge_base, "HEAD").split("\0")
    problems += [f"adds a binary file: {ln.split(chr(9))[-1]}" for ln in numstat if ln.startswith("-\t-\t")]

    # Tests may be added to, never edited or loosened, without the owner.
    added, removed = _added_and_removed(code, merge_base, "tests", ":(exclude)tests/gate/results.json")
    removed = [ln for ln in removed if ln.strip() and not ln.strip().startswith("#")]
    if removed:
        problems.append(f"changes or removes {len(removed)} existing test lines")
    if any(SKIPS_TESTS.search(ln) for ln in added):
        problems.append("adds a skip, xfail or deselect to the tests")

    problems += _weaker_tuning_results(code, merge_base)

    code_files = [p for st, _, p in changes if st != "D" and p.endswith(".py") and not p.startswith("tests/")]
    if code_files:
        suspect = sorted({m.group(0) for ln in _added_and_removed(code, merge_base, *code_files)[0]
                          for m in [SUSPECT_CODE.search(ln)] if m})
        if suspect:
            problems.append(f"product code looks at how it is run or at the gate: {suspect[:5]}")

    # Held-out pieces that the repo didn't already contain before this branch.
    corpus = []
    for path in base_files:
        if path.startswith("tests/holdout/") or not path.endswith((".py", ".txt", ".json", ".md", ".js", ".eml")):
            continue
        try:
            body = _git(code, "show", f"{merge_base}:{path}").lower()
        except subprocess.CalledProcessError:
            continue
        corpus += [body, " ".join(_words(body))]
    corpus = "\n".join(corpus)
    marks = {m for row in rows for m in _fingerprints(row["text"]) if m not in corpus}
    everything = "\n".join(_added_and_removed(code, merge_base, ".", ":(exclude)tests/holdout")[0])
    flat = " ".join(_words(everything))
    leaks = sorted(m for m in marks if m in flat or m in everything.lower())
    if leaks:
        problems.append(f"copies held-out samples ({len(leaks)} pieces), e.g. {leaks[:3]}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--code", type=Path, default=ROOT,
                        help="checkout whose rules are measured (default: this one)")
    parser.add_argument("--repeat", type=int, default=1, help="scan the set N times, in N fresh processes")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text (same exit code)")
    parser.add_argument("--write-baseline", action="store_true",
                        help="owner only: record today's numbers as the new floor")
    parser.add_argument("--check-diff", metavar="BASE",
                        help="fail if the branch in --code changes the gate or copies held-out samples")
    args = parser.parse_args(argv)
    code = args.code.resolve()

    rows, manifest_sha = load_manifest()
    if args.check_diff:
        problems = check_diff(args.check_diff, rows, code)
        for problem in problems:
            print(f"NEEDS OWNER: {problem}")
        print("diff check: " + ("FAIL" if problems else "pass"))
        return 1 if problems else 0

    base = json.loads(BASELINE.read_text(encoding="utf-8"))
    try:
        now = run(rows, args.repeat, code)
    except (GateError, subprocess.TimeoutExpired) as error:
        problems = [str(error)]
        print(json.dumps(as_json(None, base, problems), indent=1) if args.json
              else f"FAIL: {error}\neval gate: FAIL")
        return 1
    if args.write_baseline:
        BASELINE.write_text(json.dumps({"manifest_sha256": manifest_sha, **now}, indent=1) + "\n",
                            encoding="utf-8")
        print(report(now, None))
        print(f"baseline written to {BASELINE.relative_to(ROOT)}")
        return 0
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

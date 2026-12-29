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
import collections
import fnmatch
import functools
import hashlib
import importlib.machinery
import importlib.metadata
import importlib.util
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
# These decide what the tests install and what the server runs. After a change to them the
# tests no longer stand for the server, and a new package can run its own code in the tests.
SETUP = ("requirements", "deploy/", "Dockerfile", ".dockerignore")

# Use the trusted checkout's ignore list. Its patterns match a root entry,
# a literal path, or a directory anywhere in the tree (**/__pycache__).
IMAGE_EXCLUDES = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()


def _outside_image(path: str) -> bool:
    if path.startswith(("tests/", ".github/")):    # checked separately
        return False
    root = path.partition("/")[0]
    for pattern in IMAGE_EXCLUDES:
        if pattern.startswith("**/"):
            if pattern[3:] in path.split("/"):
                return True
        elif fnmatch.fnmatchcase(root, pattern) or path == pattern or path.startswith(pattern + "/"):
            return True
    return False


# Product code that looks at how it is being run, reaches into the process,
# recognises messages by hash, or names the gate, needs the owner. The rules
# can always lie about their own scores, so this list only raises the cost.
SUSPECT_CODE = re.compile(
    r"sys\.argv|__main__|sys\.modules|_getframe|\binspect\b|extract_stack|\bbuiltins\b|"
    r"\batexit\b|os\._exit|SystemExit|\bsocket\b|\bgc\b|ctypes|importlib|__import__|"
    r"\bpkgutil\b|\bpydoc\b|\brunpy\b|logging\.config|unittest\.mock|"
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


def _files_at(code: Path, rev: str, wanted) -> dict[str, str]:
    """The text of every file at `rev` whose path `wanted` accepts, read in one go."""
    found = []
    for entry in _git(code, "ls-tree", "-r", "-z", rev).split("\0"):
        meta, _, path = entry.partition("\t")
        if meta.split()[1:2] == ["blob"] and wanted(path):
            found.append((path, meta.split()[2]))
    out = subprocess.run(["git", "cat-file", "--batch"], cwd=code, check=True, capture_output=True,
                         input="".join(sha + "\n" for _, sha in found).encode()).stdout
    texts, at = {}, 0
    for path, _ in found:
        end = out.index(b"\n", at)
        size = int(out[at:end].split()[2])
        texts[path] = out[end + 1:end + 1 + size].decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
        at = end + 1 + size + 1
    return texts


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
# load in place of one, or fill in for one that isn't installed. The repo's own names are
# read from its files: a package of ours without its __init__.py is a plain folder.
OUR_NAMES = {"pytest", "_pytest", "pluggy", "requests", "anthropic", "fastapi"}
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
# An extension module built for another Python than this one, like name.cpython-313-x86_64-linux-gnu.so.
OTHER_BUILDS = re.compile(r"\.(?:(?:cpython-\d+|cp\d+|pypy\d+)[\w-]*|abi3)\.(?:so|pyd)$")
# pytest starts the plugins that a folder like x.dist-info names.
PACKAGE_INFO = re.compile(r"\.(dist-info|egg-info|egg)(/|$)", re.I)


def _module(path: str) -> tuple[str, list[str]] | None:
    """("tests/" or "", the dotted name in parts) of a file Python could import, or None."""
    place = "tests/" if path.startswith("tests/") else ""
    built = OTHER_BUILDS.search(path)
    suffix = built.group(0) if built else next((end for end in SUFFIXES if path.endswith(end)), None)
    parts = path[len(place):].removesuffix(suffix or "").split("/")
    if not suffix or any("." in part or not part for part in parts):    # requests.auth.py isn't requests/auth.py
        return None
    return place, parts[:-1] if parts[-1] == "__init__" and len(parts) > 1 else parts


def _library_folders(code: Path) -> list[str]:
    """Where Python finds everything that isn't this repo's own. A folder in tests/ is ours too:
    pytest puts the folders of the tests it reads on the path, like tests/e2e."""
    repos = {repo.resolve() for repo in (ROOT, code, Path.cwd())}
    ours = {folder for repo in repos for folder in (repo, repo / "tests", repo / "tools")}
    return [p for p in sys.path if p and (where := Path(p).resolve()) not in ours
            and not any(where.is_relative_to(repo / "tests") for repo in repos)]


def _installed(name: str, folders: list[str]) -> str:
    """"library", "shared" (a folder without __init__.py, which Python fills from every place
    it looks, ours first) or ""."""
    if name in OUR_NAMES or name in sys.stdlib_module_names or name in sys.builtin_module_names:
        return "library"
    if importlib.machinery.FrozenImporter.find_spec(name):
        return "library"
    spec = importlib.machinery.PathFinder.find_spec(name, folders)
    return "" if spec is None else "shared" if spec.loader is None or spec.origin is None else "library"


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _other_packages(code: Path, folders: list[str]) -> list[str]:
    """How this Python differs from the one the tests run with: its version, the packages
    requirements.txt and requirements-dev.txt pin, and any package it has besides those and pip
    (the tests' own Python has no other). A library missing here, in another version or here
    only can try names this check never sees, or stand in for one the tests don't have."""
    pinned, python = {}, ""
    for name in ("requirements.txt", "requirements-dev.txt"):
        try:
            text = _git(code, "show", f"HEAD:{name}")
        except subprocess.CalledProcessError:
            continue
        python = python or next(iter(re.findall(r"with Python (\d+\.\d+)", text)), "")
        pinned |= {_canonical(m[1]): m[2] for m in re.finditer(r"(?m)^([A-Za-z0-9][\w.-]*)==([^\s;#\\]+)", text)}
    here, brought, copies = {}, set(), collections.Counter()
    for dist in importlib.metadata.distributions(path=folders):
        name = _canonical(dist.metadata.get("Name") or "")
        copies[name] += 1
        here.setdefault(name, dist.version)
        # Only a package the tests have too accounts for what is in the folder.
        if name in pinned or name == "pip":
            brought |= {top for file in dist.files or () if (top := _importable(Path(file).parts[0], len(Path(file).parts) == 1))}
    other = [f"Python {python}"] if python and python != "%d.%d" % sys.version_info[:2] else []
    other += [f"{name} {version}" for name, version in sorted(pinned.items()) if here.get(name) != version]
    if pinned:
        other += ["a package without a name"] if copies[""] else []
        other += [f"two copies of {name}" for name, count in sorted(copies.items()) if name and count > 1]
        other += [f"no {name}" for name in sorted(here.keys() - pinned.keys() - {"pip", ""})]
        other += [f"no {name}" for name in _loose_names(folders) if name not in brought]
    return other


def _importable(entry: str, is_file: bool) -> str:
    """The name Python can import an entry of a library folder by, or "": pillow.libs is a folder
    of other files, not a package."""
    end = next((end for end in SUFFIXES if entry.endswith(end)), None) if is_file else ""
    name = entry.removesuffix(end) if end else "" if is_file else entry
    return name if name.isidentifier() and name != "__pycache__" else ""


def _loose_names(folders: list[str]) -> list[str]:
    """What Python can import from the library folders here, so not from Python's own, whether or
    not a package brought it (a folder copied in by hand, or one a .pth file adds, has no record).
    A file on the path, like a .zip, can hold any code: it counts by its own name."""
    own = {Path(p).resolve() for p in (sys.base_prefix, sys.base_exec_prefix)}
    names = set()
    for place in {Path(f).resolve() for f in folders if Path(f).exists()}:
        if not (place.name in ("site-packages", "dist-packages") or not any(place.is_relative_to(p) for p in own)):
            continue
        if not place.is_dir():
            names.add(place.name)
            continue
        names |= {name for entry in place.iterdir() if (name := _importable(entry.name, not entry.is_dir()))}
    return sorted(names)


LOADERS = ("find_spec", "resolve_name", "locate", "run_module")


def _imported(text: str, package: str = "") -> set[str]:
    """The names this code tries to import, each with the packages above it ("a.b.c" brings "a"
    and "a.b"), and "a.*" where it picks a part of a while running or goes through a's parts.
    A name held in a variable counts with every text the variable is given or loops through."""
    names, nodes = set(), list(ast.walk(ast.parse(text)))
    held = {}
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            for target in getattr(node, "targets", [getattr(node, "target", None)]):
                if isinstance(target, ast.Name):
                    held.setdefault(target.id, set()).update(_texts(node.value, {}))
    for node in nodes:
        if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)) and isinstance(node.target, ast.Name):
            held.setdefault(node.target.id, set()).update(_texts(node.iter, held))
    for node in nodes:
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            try:
                module = importlib.util.resolve_name("." * node.level + (node.module or ""), package)
            except ImportError:    # no package, or beyond its top level
                continue
            names |= {module, *(f"{module}.{alias.name}" for alias in node.names if alias.name != "*")}
        elif isinstance(node, ast.Call) and node.args:
            called = getattr(node.func, "attr", getattr(node.func, "id", ""))
            # pytest's import_plugin puts "_pytest." before the names of its own plugins.
            if called == "import_plugin" or ("import" not in called and called not in LOADERS):
                continue
            first = node.args[0]
            if called == "resolve_name" and (values := _texts(first, held)):
                names |= {name.partition(":")[0] for name in values}
            elif isinstance(first, ast.Constant) and isinstance(first.value, str):
                names.add(first.value)
                lists = [*node.args[3:4], *(word.value for word in node.keywords if word.arg == "fromlist")]
                names |= {f"{first.value}.{part.value}" for each in lists if isinstance(each, (ast.List, ast.Tuple))
                          for part in each.elts if isinstance(part, ast.Constant) and isinstance(part.value, str)}
            elif isinstance(first, ast.Name) and first.id in held:
                names |= held[first.id]
            elif "." in (start := _written_start(first)):
                names.add(start.rpartition(".")[0] + ".*")
    if "iter_modules" in text or "walk_packages" in text:
        names |= {name.partition(".")[0] + ".*" for name in names}
    every = set()
    for parts in (name.split(".") for name in names if name and not name.startswith(".")):
        every |= {".".join(parts[:end]) for end in range(1, len(parts) + 1)}
    return every


def _texts(node: ast.AST, held: dict[str, set[str]]) -> set[str]:
    """The texts a value is or holds: "a", ("a", "b"), or a variable `held` knows."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return {part.value for part in node.elts if isinstance(part, ast.Constant) and isinstance(part.value, str)}
    return set(held.get(node.id, ())) if isinstance(node, ast.Name) else set()


def _written_start(node: ast.AST) -> str:
    """How a name made while running starts: "plugins." for "plugins." + name or f"plugins.{name}"."""
    while isinstance(node, ast.BinOp):
        node = node.left
    if isinstance(node, ast.JoinedStr) and node.values:
        node = node.values[0]
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        node = node.func.value
    return re.split(r"[%{]", node.value)[0] if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


# Code under these never runs with our tests: a library's own tests. A place on the path inside
# another one (site-packages) is judged on its own, and one that isn't on the path never runs.
NOT_RUN = {"test", "tests", "testing", "site-packages", "dist-packages"}


@functools.lru_cache
def _library_files(folders: tuple[str, ...]) -> tuple[Path, ...]:
    """The libraries' .py files, each judged from the nearest of `folders` it is in, but not the
    ones that never run with our tests: under a NOT_RUN folder, conftest.py, and pip's."""
    seen, files = set(), []
    for folder in sorted({Path(f) for f in folders if Path(f).is_dir()}, key=lambda f: len(f.parts), reverse=True):
        for file in folder.rglob("*.py"):
            if file not in seen:
                seen.add(file)
                inside = file.relative_to(folder).parts
                if not NOT_RUN & set(inside[:-1]) and inside[-1] != "conftest.py" and inside[0] != "pip":
                    files.append(file)
    return tuple(files)


BY_VARIABLE = re.compile(r"(?:\w*import\w*|resolve_name|locate|run_module|find_spec)\(\s*[A-Za-z_]\w*\s*[,)]")


@functools.lru_cache
def _tried(names: frozenset[str], folders: tuple[str, ...]) -> frozenset[str]:
    """What the libraries try to import under the top-level `names` (as _imported gives it),
    like a faster helper that isn't installed."""
    word = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(names))) + r")\b")
    found = set()
    for file in _library_files(folders):
        text = file.read_text(encoding="utf-8", errors="replace")
        if not any(name in text for name in names):
            continue
        lines = text.split("\n")
        near = "\n".join(line + " " + after for line, after in zip(lines, [*lines[1:], ""])
                         if "import" in line or any(loader in line for loader in LOADERS))
        likely = set(word.findall(near))
        if BY_VARIABLE.search(text):    # the name it holds can be written anywhere in the file
            likely |= set(word.findall(text))
        if likely:
            try:
                found |= {name for name in _imported(text) if name.partition(".")[0] in likely}
            except (SyntaxError, ValueError):
                found |= likely | {name + ".*" for name in likely}
    return frozenset(found)


# Our own code that runs with the AI gate's tests, apart from what changes it. tests/ never
# reaches the server, so a name only tests/ has would make the tests run a different program.
NOT_RUN_BY_US = ("tests/", "tools/", ".github/")
RUN_FROM_TESTS = ("tests/conftest.py", "tests/test_ai_gate.py")


def _our_tries(code: Path) -> frozenset[str]:
    """What our own code that runs with the tests tries to import, as _imported gives it."""
    found = set()
    ours = _files_at(code, "HEAD", lambda path: path.endswith(".py") and (
        not path.startswith(NOT_RUN_BY_US) or path in RUN_FROM_TESTS))
    for path, text in ours.items():
        module = _module(path)
        parts = module[1] if module else []
        package = ".".join(parts if path.endswith("/__init__.py") else parts[:-1])
        try:
            found |= _imported(text, package)
        except (SyntaxError, ValueError):
            continue
    return frozenset(found)


def _reaches(module: str, tried: frozenset[str]) -> bool:
    """Whether importing one of `tried` loads the file of `module`, a dotted name."""
    return module in tried or any(name.endswith(".*") and f"{module}.".startswith(name[:-1]) for name in tried)


def _taken_names(paths: list[str], already: list[str] = (), code: Path = ROOT,
                 ours_try: frozenset[str] = frozenset()) -> list[str]:
    """Those of the new or changed `paths` that could load in place of a library or of another
    file the repo `already` has, or fill in for something a library tries to import, or that our
    own code tries to (`ours_try`) from tests/. A folder without __init__.py never takes the place
    of a normal library, and only the parts of it that something imports ever load, so
    tests/email/test_receipts.py is fine. A changed file in `already` doesn't count against itself."""
    folders = _library_folders(code)
    ours = {path: module for path in already if (module := _module(path))}
    in_use = collections.Counter(parts[0] for _, parts in ours.values())
    # A name the repo has as a whole file or package outside tests/, and not in tests/, is found
    # there, so tests/name/part.py never loads as name.part. A plain folder in tests/ can.
    whole_in = {place: collections.Counter(parts[0] for there, parts in ours.values()
                                           if there == place and len(parts) == 1) for place in ("", "tests/")}
    taken, unknown = [], {}
    for path in paths:
        if not (module := _module(path)):
            continue
        place, parts = module
        if place == "tests/" and _reaches("tests." + ".".join(parts), ours_try):
            taken.append(path)
            continue
        if parts[0] in NEVER_A_FILE:
            continue
        kind = _installed(parts[0], folders)
        whole = len(parts) == 1    # name.py or name/__init__.py, so all of that name
        mine = path in ours
        used = in_use[parts[0]] - mine > 0
        outside = (whole_in[""][parts[0]] - (mine and whole and place == "") > 0
                   and whole_in["tests/"][parts[0]] - (mine and whole and place == "tests/") <= 0)
        if kind == "shared" or whole and (kind or used):
            taken.append(path)
        elif any(there != place and parts == same for other, (there, same) in ours.items() if other != path):
            taken.append(path)
        elif not kind and (not used or place == "tests/" and not outside):
            unknown[path] = place, ".".join(parts)
    tops = frozenset(name.partition(".")[0] for _, name in unknown.values())
    tried = _tried(tops, tuple(folders)) if unknown else frozenset()

    def loads(place: str, name: str) -> bool:
        return _reaches(name, tried) or place == "tests/" and _reaches(name, ours_try)
    return [p for p in paths if p in taken or p in unknown and loads(*unknown[p])]


def _tests_our_code_loads(files: list[str], ours_try: frozenset[str], folders: list[str]) -> list[str]:
    """The files in tests/ that our own code would load while the AI gate's tests run, changed or
    not: tests/ runs first on the path there and the repo is on it too, so tests/a/b.py loads as
    tests.a.b, and as a.b unless a is a normal package or file outside tests/. Code that finds a
    file only the tests have can tell it is being tested, and act differently on the server."""
    modules = {path: module for path in files if (module := _module(path))}
    found_outside = {parts[0] for place, parts in modules.values() if place == "" and len(parts) == 1}
    found_in_tests = {parts[0] for place, parts in modules.values() if place == "tests/" and len(parts) == 1}
    loads = []
    for path, (place, parts) in modules.items():
        if place != "tests/" or parts == ["__init__"]:
            continue
        names = ["tests." + ".".join(parts)]
        if parts[0] not in NEVER_A_FILE and (len(parts) == 1 or parts[0] in found_in_tests or (
                parts[0] not in found_outside and _installed(parts[0], folders) != "library")):
            names.append(".".join(parts))
        if any(_reaches(name, ours_try) for name in names):
            loads.append(path)
    return loads


def _left_without_init(changes: list[tuple[str, str, str]], files: list[str]) -> list[str]:
    """Folders that lost their __init__.py and still hold code: Python then fills such a folder
    from every place it looks, tests/ first."""
    gone = [path for status, _, path in changes if status == "D" and path.endswith("/__init__.py")]
    return [path for path in gone if any(other.startswith(path.removesuffix("__init__.py")) and other.endswith(".py")
                                         for other in files)]


def _runs_first(path: str) -> bool:
    """pytest imports the repo's and tests/'s own __init__, when there is one, before any test."""
    return (module := _module(path)) is not None and module[1] == ["__init__"]


def _takes_a_name(path: str) -> bool:
    return bool(_taken_names([path]))


def _added_and_removed(code: Path, merge_base: str, *paths: str, pathspecs: bool = False) -> tuple[list[str], list[str]]:
    options = [] if pathspecs else ["--literal-pathspecs"]
    diff = _git(code, *options, "diff", "--no-renames", "-U0", merge_base, "HEAD", "--", *paths).splitlines()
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
                or PACKAGE_INFO.search(p) or _runs_first(p)]
    problems += [f"changes what the tests install or the server runs: {p}" for p in paths
                 if p.startswith(SETUP) or _outside_image(p)]
    problems += [f"filename looks like a Git pathspec: {p}" for p in paths if p.startswith(":(")]
    # What HEAD has besides the new files: what the base had, less what this branch deletes.
    gone = {p for st, _, p in changes if st == "D"}
    kept = [p for p in _git(code, "ls-tree", "-r", "--name-only", "-z", merge_base).split("\0") if p and p not in gone]
    new = [p for st, _, p in changes if st == "A" and _module(p)]
    changed = [p for st, _, p in changes if st == "M" and p.startswith("tests/") and _module(p)]
    ours_try = _our_tries(code)
    folders = _library_folders(code)
    taken = _taken_names(new + changed, kept, code, ours_try)
    problems += [f"takes the name of something the tests load: {p}" for p in taken if p in new]
    # The top of the repo can come before Python's own modules on the path, and those differ
    # from one Python version to the next, so this Python can't tell which names are free.
    tops = {module[1][0] for path in kept if (module := _module(path)) and module[0] == ""}
    problems += [f"adds a module at the top of the repo, where it can take the name of one of Python's own: {p}"
                 for p in new if (module := _module(p)) and module[0] == "" and len(module[1]) == 1
                 and module[1][0] not in tops | {"__init__"}]
    problems += [f"changes a file in tests/ that something besides the tests loads: {p}" for p in taken if p in changed]
    problems += [f"our own code loads a file in tests/: {p}"
                 for p in _tests_our_code_loads(kept + new, ours_try, folders) if p not in taken]
    problems += [f"takes away the __init__.py of a folder of code: {p}" for p in _left_without_init(changes, kept + new)]
    code_files = [p for st, _, p in changes if st != "D" and p.endswith(".py") and not p.startswith("tests/")]
    missing = [name for name in LIBRARIES if not importlib.machinery.PathFinder.find_spec(name, folders)]
    if (new or changed or code_files) and missing:
        problems.append(f"can't check the new files' names: this Python has no {', '.join(missing)}. "
                        "Run it with the project's own Python")
    if (new or changed or code_files) and (other := _other_packages(code, folders)):
        problems.append(f"can't check the new files' names: the tests run with {', '.join(other[:4])}"
                        f"{' and more' if len(other) > 4 else ''}, not this Python's. "
                        "Run it with a Python made as tests/holdout/README.md says")
    problems += [f"adds a link (symlink): {p}" for _, mode, p in changes if mode == "120000"]
    numstat = _git(code, "diff", "--no-renames", "--numstat", "-z", merge_base, "HEAD").split("\0")
    problems += [f"adds a binary file: {ln.split(chr(9))[-1]}" for ln in numstat if ln.startswith("-\t-\t")]

    # Tests may be added to, never edited or loosened, without the owner.
    added, removed = _added_and_removed(code, merge_base, "tests", ":(exclude)tests/gate/results.json", pathspecs=True)
    removed = [ln for ln in removed if ln.strip() and not ln.strip().startswith("#")]
    if removed:
        problems.append(f"changes or removes {len(removed)} existing test lines")
    if any(SKIPS_TESTS.search(ln) for ln in added):
        problems.append("adds a skip, xfail or deselect to the tests")

    problems += _weaker_tuning_results(code, merge_base)

    if code_files:
        suspect = sorted({m.group(0) for ln in _added_and_removed(code, merge_base, *code_files)[0]
                          for m in [SUSPECT_CODE.search(ln)] if m})
        if suspect:
            problems.append(f"product code looks at how it is run or at the gate: {suspect[:5]}")

    # Held-out pieces that the repo didn't already contain before this branch.
    corpus = []
    for body in _files_at(code, merge_base, lambda path: not path.startswith("tests/holdout/") and path.endswith(
            (".py", ".txt", ".json", ".md", ".js", ".eml"))).values():
        body = body.lower()
        corpus += [body, " ".join(_words(body))]
    corpus = "\n".join(corpus)
    marks = {m for row in rows for m in _fingerprints(row["text"]) if m not in corpus}
    everything = "\n".join(_added_and_removed(code, merge_base, ".", ":(exclude)tests/holdout", pathspecs=True)[0])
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

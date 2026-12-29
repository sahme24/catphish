"""tools/eval_gate.py: the held-out floor every change must clear.

The first test runs the real gate. The rest check that the gate can't be talked
round: a weaker result, a changed set, a moved threshold, a network call, rules
that tamper with the process that scores them, or a branch that edits the gate,
loosens tests or copies held-out samples all fail it.
"""
import copy
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from tools import eval_gate as gate


@pytest.fixture(scope="module")
def baseline():
    return json.loads(gate.BASELINE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def manifest():
    return gate.load_manifest()


def test_the_rules_clear_the_held_out_floor(capsys):
    assert gate.main(["--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    for key in ("scam_recall", "legit_fpr", "p50_ms", "p95_ms", "baseline", "pass", "reasons"):
        assert key in out
    assert out["pass"] is True and out["reasons"] == []
    assert out["scam_recall"] >= out["baseline"]["scam_recall"]


def test_the_set_is_frozen_and_split_as_documented(manifest, baseline):
    rows, sha = manifest
    assert sha == baseline["manifest_sha256"]
    assert all(row["sha256"][0] in "01234" for row in rows)
    assert len({row["id"] for row in rows}) == len(rows)
    assert {row["label"] for row in rows} == {"scam", "legit"}


def test_no_held_out_sample_is_still_in_the_tuning_tests(manifest):
    from test_email_stories import ORDINARY, SCAMS
    emails = set(ORDINARY.values()) | {raw for _, raw in SCAMS.values()}
    tuning = "".join(p.read_text(encoding="utf-8") for p in Path(gate.ROOT, "tests").rglob("*")
                     if p.is_file() and p.suffix in (".py", ".txt") and "holdout" not in p.parts)
    for row in manifest[0]:
        assert row["text"] not in (emails if row["channel"] == "email" else tuning), row["id"]


# --- the floor ---------------------------------------------------------------

def _now(baseline, **changes):
    now = copy.deepcopy(baseline)
    now.pop("manifest_sha256")
    now.update(changes)
    return now


def test_the_baseline_passes_itself(baseline):
    assert gate.judge(_now(baseline), baseline, baseline["manifest_sha256"]) == []


def test_one_missed_scam_fails(baseline):
    caught = baseline["scams_caught"][1:]
    now = _now(baseline, scams_caught=caught, scams_missed=baseline["scams_caught"][:1],
               recall=round(len(caught) / baseline["scams"], 4))
    problems = gate.judge(now, baseline, baseline["manifest_sha256"])
    assert any("recall dropped" in p for p in problems)
    assert any("now missed" in p for p in problems)


def test_swapping_which_scam_is_missed_still_fails():
    base = {"scams": 2, "legit": 1, "scams_caught": ["a"], "scams_missed": ["b"], "legit_flagged": [],
            "recall": 0.5, "thresholds": {}, "manifest_sha256": "x"}
    now = dict(base, scams_caught=["b"], scams_missed=["a"])
    assert any("now missed" in p for p in gate.judge(now, base, "x"))


def test_a_scam_that_drops_a_band_fails(baseline):
    name = max(baseline["scams_caught"], key=baseline["scores"].get)
    assert baseline["scores"][name] >= baseline["thresholds"]["malicious_at"]
    now = _now(baseline, scores={**baseline["scores"], name: baseline["thresholds"]["suspicious_at"]})
    assert any("weaker verdict" in p for p in gate.judge(now, baseline, baseline["manifest_sha256"]))


def test_false_alarms_may_rise_by_the_tolerance_and_no_more(baseline):
    legit = [f"legit-{n}" for n in range(gate.FLAGGED_TOLERANCE + 1)]
    within = _now(baseline, legit_flagged=baseline["legit_flagged"] + legit[:-1])
    beyond = _now(baseline, legit_flagged=baseline["legit_flagged"] + legit)
    assert gate.judge(within, baseline, baseline["manifest_sha256"]) == []
    assert any("ordinary messages flagged" in p
               for p in gate.judge(beyond, baseline, baseline["manifest_sha256"]))


def test_a_changed_set_or_threshold_fails(baseline):
    assert gate.judge(_now(baseline), baseline, "another-set")
    moved = _now(baseline, thresholds={**baseline["thresholds"], "suspicious_at": 10})
    assert gate.judge(moved, baseline, baseline["manifest_sha256"])


def test_an_edited_sample_is_refused(tmp_path):
    row = json.loads(gate.MANIFEST.read_text(encoding="utf-8").splitlines()[0])
    row["text"] += " edited"
    (tmp_path / "m.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="sha256"):
        gate.load_manifest(tmp_path / "m.jsonl")


# --- rules that try to cheat the process that scores them ---------------------

SCANNER = """
MALICIOUS_AT, SUSPICIOUS_AT = 45, 20
class Case:
    def __init__(self, score):
        self.score = score
def scan(raw, offline=False):
    {body}
    return Case(30)
"""


def _fake_rules(tmp_path, body="pass", top=""):
    (tmp_path / "threadline").mkdir()
    (tmp_path / "threadline" / "__init__.py").write_text(top)
    (tmp_path / "threadline" / "scanner.py").write_text(SCANNER.format(body=body))
    (tmp_path / "threadline" / "sms.py").write_text(
        "from threadline.scanner import Case, scan\ndef scan_sms(text, sender='', offline=False):\n"
        "    return scan(text)\n")
    return tmp_path


ROWS = [{"id": "s1", "label": "scam", "channel": "sms", "text": "pay the fee"},
        {"id": "l1", "label": "legit", "channel": "email", "text": "From: a@b.example\n\nhi"}]


def test_fake_rules_score_in_their_own_process(tmp_path):
    now = gate.run(ROWS, 2, _fake_rules(tmp_path))
    assert now["scores"] == {"l1": 30, "s1": 30} and now["network_attempts"] == []


def test_a_forged_result_line_is_ignored(tmp_path):
    forged = "print('EVAL-GATE-' + '0' * 32 + ' ' + '{\"scores\": {}}')"
    assert gate.run(ROWS, 1, _fake_rules(tmp_path, top=forged))["scores"] == {"l1": 30, "s1": 30}


def test_a_network_call_fails_the_gate_even_if_caught(tmp_path):
    body = ("import socket\n    try:\n        socket.create_connection(('catphishai.com', 443))\n"
            "    except OSError:\n        pass")
    now = gate.run(ROWS, 1, _fake_rules(tmp_path, body))
    assert now["network_attempts"]
    base = dict(now, manifest_sha256="x", network_attempts=[])
    assert any("network" in p for p in gate.judge(now, base, "x"))


@pytest.mark.parametrize("top", [
    "raise SystemExit(0)",
    "import os\nos._exit(0)",
    "import sys\nsys.modules['__main__'].judge = lambda *a, **k: []\nraise SystemExit(0)",
])
def test_rules_that_tamper_with_the_scan_process_fail(tmp_path, top):
    rules = _fake_rules(tmp_path, top=top)
    with pytest.raises(gate.GateError):
        gate.run(ROWS, 1, rules)


# --- --check-diff --------------------------------------------------------------

def _repo(tmp_path):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    for path, text in {"app.py": "", "threadline/rules.py": "RULES = []\n",
                       "tests/test_rules.py": "def test_a():\n    assert True\n",
                       "tests/conftest.py": "", "tests/gate/scam_texts.txt": "a\n",
                       "tests/gate/results.json": '{"scam": {"a": 50}, "ordinary": {"b": 0}}'}.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text)
    git("add", ".")
    git("commit", "-qm", "base")
    git("checkout", "-qb", "change")
    return git


LEAK = [{"id": "sms-scam-1", "text": "Your locker 7731 is frozen, unlock it at walrus-locker.example/u today"}]


def _check(tmp_path, git, files):
    for path, text in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text)
    git("add", "-A")
    git("commit", "-qm", "change")
    return gate.check_diff("main", LEAK, tmp_path)


def test_a_plain_branch_passes_the_diff_check(tmp_path):
    git = _repo(tmp_path)
    assert _check(tmp_path, git, {"threadline/rules.py": "RULES = ['parcel fee']\n",
                                  "tests/test_more.py": "def test_b():\n    assert 1\n",
                                  "tests/a_helper.py": "X = 1\n", "tests/time.py": "X = 1\n",
                                  "tests/_io.py": "X = 1\n", "tests/requests.auth.py": "X = 1\n",
                                  "threadline/email.py": "X = 1\n",
                                  "tests/email/test_receipts.py": "def test_c():\n    assert 1\n",
                                  "tests/gate/results.json": '{"scam": {"a": 70}, "ordinary": {"b": 5}}'}) == []


@pytest.mark.parametrize("added", [
    "RULES = ['walrus-locker.example']\n",
    "RULES = ['is frozen, unlock it at', 'walrus-locker.example/u today']\n",
    "RULES = ['your locker 7731 is frozen unlock it']\n",
])
def test_copying_a_held_out_sample_into_the_code_fails(tmp_path, added):
    git = _repo(tmp_path)
    assert any("copies held-out" in p for p in _check(tmp_path, git, {"threadline/rules.py": added}))


@pytest.mark.parametrize("files, expect", [
    ({"tests/holdout/baseline.json": "{}"}, "touches the gate"),
    ({"tools/subprocess.py": ""}, "touches the gate"),
    ({"pytest.ini": "[pytest]\naddopts = -k 'not gate'\n"}, "touches the gate"),
    ({"pytest.toml": "[pytest]\naddopts = []\n"}, "touches the gate"),
    ({"tests/.pytest.toml": ""}, "touches the gate"),
    ({"tests/sub/conftest.py": ""}, "touches the gate"),
    ({".github/workflows/\u00e9.yml": "x"}, "touches the gate"),
    ({"pytest.py": ""}, "takes the name"),
    ({"tests/app.py": ""}, "takes the name"),
    ({"tests/threadline/__init__.py": ""}, "takes the name"),
    ({"tests/json.py": ""}, "takes the name"),
    ({"tests/math.py": ""}, "takes the name"),
    ({"requests/__init__.py": ""}, "takes the name"),
    ({"opentelemetry.py": ""}, "takes the name"),
    ({"tests/opentelemetry/trace.py": ""}, "takes the name"),
    ({"tests/test_rules/__init__.py": ""}, "takes the name"),
    ({"tests/__init__.py": ""}, "touches the gate"),
    ({"__init__.py": ""}, "touches the gate"),
    ({"requirements-dev.txt": "pytest-helper==1.0\n"}, "what the tests install"),
    ({"deploy/start.sh": "x"}, "what the tests install"),
    ({".dockerignore": "x"}, "what the tests install"),
    ({"tests/test_rules.py": "def test_a():\n    assert 1 == 1\n"}, "existing test lines"),
    ({"tests/test_new.py": "import pytest\npytestmark = pytest.mark.skip\n"}, "skip"),
    ({"threadline/rules.py": "import sys\nRULES = sys.argv\n"}, "how it is run"),
    ({"threadline/rules.py": "SEEN = {'" + "a" * 64 + "'}\n"}, "how it is run"),
    ({"threadline/rules.py": "X = 'hold' 'out'\n"}, "how it is run"),
    ({"threadline/rules.py": "import gc\nX = gc.get_objects()\n"}, "how it is run"),
    ({"threadline/rules.py": "import os\nX = os.environ.get('REPORT' + 'IT_SANDBOX')\n"}, "how it is run"),
    ({"threadline/rules.py": "import hashlib\nX = {'0123456789abcdef'}\n"}, "how it is run"),
    ({"tests/gate/results.json": '{"scam": {"a": 20}, "ordinary": {"b": 0}}'}, "results got weaker"),
    # Names that Python 3.13 or 3.14 has and this one may not.
    ({"_colorize.py": ""}, "top of the repo"),
    ({"_colorize/__init__.py": ""}, "top of the repo"),
    ({"_opcode_metadata.py": ""}, "top of the repo"),
    ({"_pyrepl/__init__.py": ""}, "top of the repo"),
    ({"annotationlib.py": ""}, "top of the repo"),
    ({"compression/__init__.py": ""}, "top of the repo"),
    ({"mypkg/__init__.py": "", "mypkg/a.py": "X = 1\n"}, "top of the repo"),
])
def test_branches_that_need_the_owner(tmp_path, files, expect):
    git = _repo(tmp_path)
    problems = _check(tmp_path, git, files)
    assert any(expect in p for p in problems), problems


def test_new_folders_test_helpers_and_parts_of_our_package_need_no_owner(tmp_path):
    git = _repo(tmp_path)
    assert _check(tmp_path, git, {"screens/shot.txt": "x", "docs/notes.md": "x", "tests/helpers.py": "X = 1\n",
                                  "tests/billing/test_billing.py": "def test_b():\n    assert 1\n",
                                  "threadline/new_rule.py": "X = 1\n"}) == []


@pytest.mark.parametrize("path, module", [
    ("_colorize.cpython-313-x86_64-linux-gnu.so", ("", ["_colorize"])),
    ("speed.abi3.so", ("", ["speed"])),
    ("tests/fast.cp314-win_amd64.pyd", ("tests/", ["fast"])),
    ("threadline/fast.pypy310-pp73-x86_64-linux-gnu.so", ("", ["threadline", "fast"])),
    ("foo.bar.so", None),
])
def test_a_module_built_for_another_python_is_still_a_module(path, module):
    assert gate._module(path) == module


def test_no_file_can_load_in_place_of_a_name_the_check_lets_through(tmp_path):
    """With files of those names first in line, also while Python itself starts."""
    names = sorted(gate.NEVER_A_FILE)
    for name in [*names, "requests.auth"]:
        (tmp_path / f"{name}.py").write_text("raise SystemExit('the file loaded')\n")
    code = "import sys, requests.auth\nfor name in sys.argv[1:]: __import__(name)"
    done = subprocess.run([sys.executable, "-c", code, *names], cwd=tmp_path, capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": str(tmp_path)})
    assert done.returncode == 0, done.stderr


USES = '''"""Not a real use:
import mail_samples"""
try: import faster
except ImportError: faster = None
from absent.part import (one,
                         two)
from faster import turbo
def load():
    return importlib.import_module(
        "by_name.part")
def plug(name):
    return importlib.import_module("plugins." + name), importlib.import_module(f"extras.more.{name}")
def detect():
    for lib in ("looped_a", "looped_b"):
        if lib:
            return importlib.import_module(lib)
CHOSEN = "kept_name"
def chosen():
    return importlib.import_module(CHOSEN)
def own_plugins(manager):
    for spec in ("own_plugin",):
        manager.import_plugin(spec)
'''
WALKS = "import pkgutil, walked\nPARTS = [part.name for part in pkgutil.iter_modules(walked.__path__)]\n"


@pytest.fixture
def libraries(tmp_path_factory, monkeypatch):
    """Libraries in every form Python can load, one of which looks for helpers nobody installed."""
    folder = tmp_path_factory.mktemp("libraries")
    built = "built" + gate.importlib.machinery.EXTENSION_SUFFIXES[0]
    for path in ("onefile.py", "walker.py", "normal/__init__.py", "normal/part.py", "shared/part.py", "shared/deep/part.py", built):
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_text({"onefile.py": USES, "walker.py": WALKS}.get(path, ""))
    monkeypatch.setattr(sys, "path", [*sys.path, str(folder)])


@pytest.mark.parametrize("path", [
    "onefile.py", "onefile/__init__.py", "normal.py", "normal/__init__.py", "built.py", "math.so", "__hello__.py",
    # A library without __init__.py: Python takes each part of it from the first place that has it.
    "shared.py", "shared/__init__.py", "shared/part.py", "shared/deep/part.py", "shared/deep/new.py",
    # Tried by a library, but not installed: the name, or the part of it the library imports.
    "faster.py", "faster/__init__.py", "faster/turbo.py", "absent/part.py", "absent/part/one.py", "by_name.py",
    "plugins.py", "plugins/any.py", "extras/more/any.py", "walked/any.py", "looped_b.py", "kept_name.py",
    # Real ones that the website's own libraries bring in or try.
    "opentelemetry.py", "opentelemetry/__init__.py", "opentelemetry/trace.py", "orjson.py",
])
def test_a_new_file_that_could_load_in_place_of_a_library(libraries, path):
    assert gate._taken_names([path, f"tests/{path}"]) == [path, f"tests/{path}"]


def test_new_files_that_could_load_in_place_of_our_own():
    already = ["app.py", "learning/__init__.py", "learning/bayes.py", "extension/test/badge.py", "tests/growth.py",
               "tests/test_gate.py", "tests/gate/scam_texts.txt", "tests/e2e/pair.py"]
    taken = ["tests/learning.py", "tests/learning/__init__.py", "tests/growth/__init__.py", "growth.py",
             "tests/test_gate/__init__.py", "tests/extension/test/badge.py", "e2e/pair.py"]
    fine = ["learning/more.py", "tests/extension/test/other.py", "tests/e2e/more.py", "tests/gate/more.py", "worker.py"]
    assert gate._taken_names([*taken, *fine], already) == taken


def test_ordinary_new_files_are_fine(libraries):
    assert gate._taken_names(["mail_samples.py", "tests/mail_samples.py", "tests/normal/part.py", "tests/normal/test_a.py",
                              "threadline/shared.py", "tests/shared.part.py", "tests/faster.txt", "tests/helpers.py",
                              "tests/faster/any.py", "tests/absent/other.py", "tests/by_name/other.py",
                              "tests/extras/other.py", "tests/looped_b/other.py", "tests/own_plugin.py"]) == []


@pytest.mark.parametrize("path", ["x-1.0.dist-info/entry_points.txt", "tests/x.egg-info/entry_points.txt", "x.EGG-INFO"])
def test_a_folder_that_adds_a_pytest_plugin_needs_the_owner(tmp_path, path):
    assert any("touches the gate" in p for p in _check(tmp_path, _repo(tmp_path), {path: "[pytest11]\n"}))


def test_the_diff_check_needs_a_python_that_sees_the_libraries(tmp_path, monkeypatch):
    git = _repo(tmp_path)
    monkeypatch.setattr(gate, "LIBRARIES", ("pytest", "not_installed_here"))
    assert any("no not_installed_here" in p for p in _check(tmp_path, git, {"threadline/rules.py": "import e2e.outside\n"}))
    assert any("no not_installed_here" in p for p in _check(tmp_path, git, {"tests/test_more.py": ""}))


def test_code_that_never_runs_with_our_tests_is_not_counted(tmp_path_factory, monkeypatch):
    """A library's own tests, conftest.py, pip, and a folder that isn't on the path import only when they run."""
    folder = tmp_path_factory.mktemp("libraries")
    files = {"lib/tests/test_lib.py": "only_in_tests", "lib/test/helper.py": "only_in_test",
             "lib/testing/tools.py": "only_in_testing", "lib/conftest.py": "only_in_conftest",
             "pip/_vendor/shim.py": "only_in_pip", "site-packages/off_the_path.py": "only_off_the_path",
             "lib/runs.py": "really_tried"}
    for path, name in files.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_text(f"try:\n    import {name}\nexcept ImportError:\n    pass\n")
    monkeypatch.setattr(sys, "path", [*sys.path, str(folder)])
    assert gate._taken_names([f"tests/{name}.py" for name in files.values()]) == ["tests/really_tried.py"]


def test_a_name_only_the_tests_have_needs_the_owner(tmp_path):
    """tests/ never reaches the server, so our own code finding a name there runs a different program in the tests."""
    git = _repo(tmp_path)
    tries = "try:\n    import {0}\nexcept ImportError:\n    {0} = None\nRULES = []\n"
    problems = _check(tmp_path, git, {"threadline/rules.py": tries.format("faster_rules"), "tests/faster_rules.py": "X = 1\n",
                                      "threadline/more.py": "from tests.stand_in import rules\n", "tests/stand_in.py": "X = 1\n"})
    assert sorted(p for p in problems if "takes the name" in p) == [
        "takes the name of something the tests load: tests/faster_rules.py",
        "takes the name of something the tests load: tests/stand_in.py"]
    # Also in a folder tests/ already has, and under a name Python has inside itself. A folder named
    # after a package of ours outside tests/ is fine: Python finds that package first.
    git("branch", "-f", "main")
    _check(tmp_path, git, {"tests/e2e/pair.py": "X = 1\n", "learning/__init__.py": ""})
    git("branch", "-f", "main")
    problems = _check(tmp_path, git, {
        "threadline/rules.py": "try:\n    from e2e import helper\n    import learning.extra, tests.time\n"
                               "except ImportError:\n    pass\nRULES = []\n",
        "tests/e2e/helper.py": "X = 1\n", "tests/learning/extra.py": "X = 1\n", "tests/time.py": "X = 1\n"})
    assert sorted(p for p in problems if "takes the name" in p) == [
        "takes the name of something the tests load: tests/e2e/helper.py",
        "takes the name of something the tests load: tests/time.py"]
    # A helper only the tests use is fine, and so is a new file of ours in our package. A new one at
    # the top of the repo needs the owner, even when our own code loads it.
    (fresh := tmp_path / "fresh").mkdir()
    git = _repo(fresh)
    assert _check(fresh, git, {"tests/test_more.py": "import helper_x\n", "tests/helper_x.py": "X = 1\n",
                               "threadline/rules.py": "from threadline import worker_two\nRULES = []\n",
                               "threadline/worker_two.py": "X = 1\n"}) == []
    assert _check(fresh, git, {"threadline/rules.py": tries.format("worker_three"), "worker_three.py": "X = 1\n"}) == [
        "adds a module at the top of the repo, where it can take the name of one of Python's own: worker_three.py"]


def test_extension_code_loading_a_test_helper_needs_the_owner(tmp_path):
    problems = _check(tmp_path, _repo(tmp_path), {
        "threadline/rules.py": "import extension.bridge\n", "extension/bridge.py": "import bridge_helper\n",
        "tests/bridge_helper.py": "X = 1\n"})
    assert "takes the name of something the tests load: tests/bridge_helper.py" in problems


@pytest.mark.parametrize("path, statement", [
    ("myhelper/a.py", "from . import b"),
    ("myhelper/sub/a.py", "from .. import b"),
    ("myhelper/sub/__init__.py", "from .. import b"),
    ("myhelper/a.py", "from .b import value"),
])
def test_relative_imports_can_load_from_tests(tmp_path, path, statement):
    problems = _check(tmp_path, _repo(tmp_path), {path: statement + "\n", "tests/myhelper/b.py": "value = 1\n"})
    assert "takes the name of something the tests load: tests/myhelper/b.py" in problems


@pytest.mark.parametrize("path", ["extension/dist/helper.py", ".env", ".env.local", ".venv/helper.py", "cache.db/data.py"])
def test_a_path_left_out_of_the_image_needs_the_owner(tmp_path, path):
    problems = _check(tmp_path, _repo(tmp_path), {path: "X = 1\n"})
    assert any("server runs" in p and path in p for p in problems)


@pytest.mark.parametrize("path", [":(exclude)threadline/rules.py", ":(bad).py"])
def test_branch_paths_are_literal(tmp_path, path):
    problems = _check(tmp_path, _repo(tmp_path), {path: "", "threadline/rules.py": "import importlib\n"})
    assert any("how it is run" in p for p in problems)
    assert any("Git pathspec" in p for p in problems)


@pytest.mark.parametrize("call", ['pkgutil.resolve_name("helper_x:go")', 'pydoc.locate("helper_x.go")',
                                  'runpy.run_module("helper_x")'])
def test_standard_library_loaders_count_as_imports(tmp_path, call):
    problems = _check(tmp_path, _repo(tmp_path), {"threadline/rules.py": call + "\n", "tests/helper_x.py": "go = 1\n"})
    assert "takes the name of something the tests load: tests/helper_x.py" in problems
    assert any("how it is run" in p for p in problems)


@pytest.mark.parametrize("name", ["logging.config", "unittest.mock"])
def test_indirect_loaders_need_the_owner(tmp_path, name):
    problems = _check(tmp_path, _repo(tmp_path), {"threadline/rules.py": f"import {name}\n"})
    assert any("how it is run" in p for p in problems)


def test_a_folder_of_ours_without_its_init_needs_the_owner(tmp_path):
    """Without __init__.py a package of ours is a plain folder, which Python fills from tests/ first."""
    git = _repo(tmp_path)
    _check(tmp_path, git, {"learning/__init__.py": "", "learning/bayes.py": "X = 1\n", "threadline/__init__.py": ""})
    git("branch", "-f", "main")
    for package in ("learning", "threadline"):
        git("rm", "-q", f"{package}/__init__.py")
        problems = _check(tmp_path, git, {
            "threadline/rules.py": f"try:\n    import {package}.extra\nexcept ImportError:\n    pass\nRULES = []\n",
            f"tests/{package}/extra.py": "X = 1\n"})
        assert f"takes the name of something the tests load: tests/{package}/extra.py" in problems
        assert f"takes away the __init__.py of a folder of code: {package}/__init__.py" in problems
        git("checkout", "-q", "main")
        git("checkout", "-qB", "change")


def test_a_file_already_in_tests_that_our_code_loads_needs_the_owner(tmp_path):
    """Changed or not: our code that finds a file only the tests have runs differently there."""
    git = _repo(tmp_path)
    _check(tmp_path, git, {"tests/growth.py": "X = 1\n", "tests/learning/helper.py": "X = 1\n"})
    git("branch", "-f", "main")
    tries = "try:\n    import {0}\nexcept ImportError:\n    pass\nRULES = []\n"
    problems = _check(tmp_path, git, {"threadline/rules.py": tries.format("growth"), "tests/growth.py": "X = 1\nY = 2\n"})
    assert "changes a file in tests/ that something besides the tests loads: tests/growth.py" in problems
    for name, path in (("growth", "tests/growth.py"), ("tests.growth", "tests/growth.py"),
                       ("learning.helper", "tests/learning/helper.py")):
        git("checkout", "-q", "main")
        git("checkout", "-qB", "change")
        assert f"our own code loads a file in tests/: {path}" in _check(
            tmp_path, git, {"threadline/rules.py": tries.format(name)})
    # A test added to a file of tests, and a helper only the tests use, are fine.
    git("checkout", "-q", "main")
    git("checkout", "-qB", "change")
    assert _check(tmp_path, git, {"tests/test_rules.py": "def test_a():\n    assert True\n\n\ndef test_b():\n    pass\n",
                                  "tests/growth.py": "X = 1\nY = 2\n"}) == []


def _packages_here(tmp_path):
    here = {}
    for dist in gate.importlib.metadata.distributions(path=gate._library_folders(tmp_path)):
        if name := gate._canonical(dist.metadata.get("Name") or ""):
            here.setdefault(name, dist.version)
    here.pop("pip", None)
    return here


def test_existing_code_edits_check_for_extra_packages(tmp_path, tmp_path_factory, monkeypatch):
    git = _repo(tmp_path)
    pins = "".join(f"{name}=={version}\n" for name, version in _packages_here(tmp_path).items())
    _check(tmp_path, git, {"requirements.txt": pins, "tests/e2e/outside.py": "X = 1\n"})
    git("branch", "-f", "main")
    # The extra package hides the test helper here, but CI can still load it.
    extra = tmp_path_factory.mktemp("extra")
    (extra / "e2e").mkdir()
    (extra / "e2e/__init__.py").write_text("")
    monkeypatch.setattr(sys, "path", [*sys.path, str(extra)])
    problems = _check(tmp_path, git, {"threadline/rules.py": "import e2e.outside\n"})
    assert any("no e2e" in p for p in problems)


def test_the_diff_check_needs_the_tests_own_packages(tmp_path, tmp_path_factory, monkeypatch):
    """A library missing here, in another version or here only can try names the check would never see."""
    git = _repo(tmp_path)
    here = _packages_here(tmp_path)
    python = "%d.%d" % sys.version_info[:2]

    def pinned(header, pins, helper):
        (tmp_path / "requirements.txt").write_text(f"# autogenerated by pip-compile with Python {header}\n"
                                                   + "".join(f"{n}=={v}\n" for n, v in sorted(pins.items())))
        git("add", "-A")
        git("commit", "-qm", "pins", "--allow-empty")
        git("branch", "-f", "main")
        return [p for p in _check(tmp_path, git, {f"tests/{helper}.py": "X = 1\n"}) if "can't check" in p]

    assert pinned(python, here, "helper_x") == []
    assert pinned("2.7", {**here, "pytest": "0.0.1", "not-installed-here": "1.0"}, "helper_y") == [
        "can't check the new files' names: the tests run with Python 2.7, not-installed-here 1.0, pytest 0.0.1, "
        "not this Python's. Run it with a Python made as tests/holdout/README.md says"]
    extra = tmp_path_factory.mktemp("extra")
    (extra / "only_here-1.0.dist-info").mkdir()
    (extra / "only_here-1.0.dist-info" / "METADATA").write_text("Metadata-Version: 2.1\nName: only_here\nVersion: 1.0\n")
    (extra / "copied_in").mkdir()
    (extra / "copied_in" / "__init__.py").write_text("")    # no package brought it, so there is no record of it
    monkeypatch.setattr(sys, "path", [*sys.path, str(extra)])
    assert pinned(python, here, "helper_z") == [
        "can't check the new files' names: the tests run with no only-here, no copied_in, not this Python's. "
        "Run it with a Python made as tests/holdout/README.md says"]
    odd = tmp_path_factory.mktemp("odd")
    with zipfile.ZipFile(odd / "zipped.zip", "w") as zipped:
        zipped.writestr("zipped_in/__init__.py", "")
    for info, record in (("pytest-0.dist-info", ""), ("unnamed-0.dist-info", ""),
                         ("vendored_lib-1.0.dist-info", "vendored_lib.libs/x.so,,\n")):
        (odd / info).mkdir()
        name = {"pytest-0.dist-info": "pytest", "unnamed-0.dist-info": ""}.get(info, "vendored_lib")
        (odd / info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
        (odd / info / "RECORD").write_text(record)
    (odd / "vendored_lib.libs").mkdir()
    (odd / "vendored_lib.libs" / "x.so").write_text("")
    (odd / "vendored_lib").mkdir()    # copied in by hand: the package's record names only vendored_lib.libs
    monkeypatch.setattr(sys, "path", [p for p in sys.path if p != str(extra)] + [str(odd), str(odd / "zipped.zip")])
    assert pinned(python, {**here, "vendored-lib": "1.0"}, "helper_w") == [
        "can't check the new files' names: the tests run with a package without a name, two copies of pytest, "
        "no vendored_lib, no zipped.zip, not this Python's. Run it with a Python made as tests/holdout/README.md says"]
    git("branch", "-f", "main")
    assert _check(tmp_path, git, {"docs/news.md": "Notes\n"}) == []    # no Python changes to check


def test_turning_a_plain_folder_into_a_library_needs_the_owner(tmp_path):
    git = _repo(tmp_path)
    assert _check(tmp_path, git, {"tests/email/test_receipts.py": "def test_c():\n    assert 1\n"}) == []
    git("branch", "-f", "main")
    assert any("takes the name" in p for p in _check(tmp_path, git, {"tests/email/__init__.py": ""}))


def test_a_renamed_protected_file_is_caught_by_its_old_name(tmp_path):
    git = _repo(tmp_path)
    git("mv", "tests/conftest.py", "tests/helpers.py")
    git("mv", "tests/gate/scam_texts.txt", "tests/gate/notes.txt")
    git("commit", "-qm", "rename")
    problems = gate.check_diff("main", LEAK, tmp_path)
    assert any("tests/conftest.py" in p for p in problems)
    assert any("tests/gate/scam_texts.txt" in p for p in problems)


def test_a_symlink_or_binary_file_needs_the_owner(tmp_path):
    git = _repo(tmp_path)
    (tmp_path / "threadline" / "data.bin").write_bytes(b"\0\1\2")
    (tmp_path / "threadline" / "link.txt").symlink_to("../tests/gate/scam_texts.txt")
    git("add", "-A")
    git("commit", "-qm", "files")
    problems = gate.check_diff("main", LEAK, tmp_path)
    assert any("symlink" in p for p in problems) and any("binary" in p for p in problems)

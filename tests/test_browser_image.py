"""The isolated browser image copies an explicit list of threadline modules
(deploy/Dockerfile.browser). If a module the worker imports, directly or
not, is missing from that list, the worker crashes on start and link
sandboxing silently goes down. Check the import closure against the list."""

import ast
import os
import re
import shutil
import subprocess
import sys
from importlib import metadata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "threadline"


def _copied_modules() -> set[str]:
    text = (ROOT / "deploy" / "Dockerfile.browser").read_text()
    text = text.replace("\\\n", " ")
    names = set()
    for line in text.splitlines():
        if line.startswith("COPY ") and "./threadline/" in line:
            names |= {Path(p).stem for p in re.findall(r"threadline/(\w+)\.py", line)}
    return names


def _local_imports(module: str) -> set[str]:
    tree = ast.parse((PKG / f"{module}.py").read_text())
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            if node.module:
                found.add(node.module.split(".")[0])
            else:
                found |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and \
                node.module.startswith("threadline."):
            found.add(node.module.split(".")[1])
    return {m for m in found if (PKG / f"{m}.py").is_file()}


def test_browser_image_includes_every_module_the_worker_imports():
    copied = _copied_modules()
    seen, todo = set(), ["browser_worker"]
    while todo:
        mod = todo.pop()
        if mod in seen:
            continue
        seen.add(mod)
        todo.extend(_local_imports(mod) - seen)
    missing = sorted(seen - copied)
    assert not missing, f"add to deploy/Dockerfile.browser COPY: {missing}"


def _copied_paths(stage: str) -> list[str]:
    """The files and folders of ours that one stage of the Dockerfile copies."""
    text = (ROOT / "deploy" / "Dockerfile.browser").read_text().replace("\\\n", " ")
    part = re.split(r"^FROM .* AS ", text, flags=re.M)
    part = next(p for p in part if p.split()[:1] == [stage])
    copies = [line.split()[1:-1] for line in part.splitlines() if line.startswith("COPY ")]
    return [path for paths in copies for path in paths if path.startswith("threadline/")]


@pytest.mark.parametrize("stage, module", [("browser", "browser_worker"), ("egress", "egress")])
def test_it_starts_with_nothing_but_the_files_it_is_given(tmp_path, stage, module):
    """A file that isn't Python, such as a list of names, is needed just as much."""
    for path in _copied_paths(stage):
        to = tmp_path / path
        to.parent.mkdir(parents=True, exist_ok=True)
        if path.endswith("/"):
            shutil.copytree(ROOT / path, to)
        else:
            shutil.copy(ROOT / path, to)
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"} | {"REPORTIT_BROWSER_ROLE": "worker"}
    ran = subprocess.run([sys.executable, "-B", "-c", f"import threadline.{module} as m; print(m.__file__)"],
                         cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    assert ran.returncode == 0, ran.stderr[-600:]
    assert ran.stdout.startswith(str(tmp_path)), "it has to read the copies, not our own folder"


def _installed() -> set[str]:
    """The packages the image installs, and what they bring along."""
    text = (ROOT / "deploy" / "Dockerfile.browser").read_text().replace("\\\n", " ")
    todo = re.search(r"pip install --no-cache-dir -c \S+ ([^&\n]+)", text)[1].split()
    found = set()
    while todo:
        name = todo.pop().lower().replace("_", "-")
        if name not in found:
            found.add(name)
            todo += [re.match(r"[\w.-]+", need)[0] for need in metadata.requires(name) or [] if "extra ==" not in need]
    return found


def test_the_browser_image_installs_every_package_its_files_need():
    whose, installed = metadata.packages_distributions(), _installed()
    missing = set()
    for module in _copied_modules():
        for node in ast.parse((PKG / f"{module}.py").read_text()).body:
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                [node.module] if isinstance(node, ast.ImportFrom) and not node.level else []
            missing |= {(module, name) for name in names if (top := name.split(".")[0]) not in sys.stdlib_module_names
                        and not installed & {owner.lower().replace("_", "-") for owner in whose.get(top, [])}}
    assert not missing, f"add to the pip install line in deploy/Dockerfile.browser: {sorted(missing)}"

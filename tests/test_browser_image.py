"""The isolated browser image copies an explicit list of threadline modules
(deploy/Dockerfile.browser). If a module the worker imports, directly or
not, is missing from that list, the worker crashes on start and link
sandboxing silently goes down. Check the import closure against the list."""

import ast
import re
from pathlib import Path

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

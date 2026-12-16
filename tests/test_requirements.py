"""requirements.txt and requirements-dev.txt are made from the .in files. A
change to an .in file does nothing until they are remade, so catch that here."""

from pathlib import Path

from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parent.parent


def _read(name: str) -> dict[str, Requirement]:
    lines = (line.split("#")[0].strip()
             for line in (ROOT / name).read_text(encoding="utf-8").splitlines())
    found = [Requirement(line) for line in lines if line and not line.startswith("-r")]
    return {r.name: r for r in found}


def test_exact_versions_fit_the_ranges():
    server, dev = _read("requirements.txt"), _read("requirements-dev.txt")
    assert all(str(r.specifier).startswith("==") for r in [*server.values(), *dev.values()])
    # CI tests the dev file and the server runs the other one.
    assert {n: str(dev[n]) for n in server} == {n: str(r) for n, r in server.items()}
    for wanted in [*_read("requirements.in").values(), *_read("requirements-dev.in").values()]:
        version = str(dev[wanted.name].specifier).removeprefix("==")
        assert wanted.specifier.contains(version), f"{wanted} is locked to {version}"

"""Tests share the imported FastAPI instance. Isolate short-lived work limits."""

import os
import re

import pytest

# Tests never download the real scam lists. test_feeds.py brings its own.
os.environ["REPORTIT_SCAM_LISTS"] = "off"

from threadline.admission import WorkBudget  # noqa: E402


@pytest.hookimpl(tryfirst=True)
def pytest_cmdline_main(config):
    """GitHub's machines have nothing else to do, so four files run at a time there. Most of them
    wait for a browser. Each file stays in one piece. Here, "-n 3 --dist loadfile" does the same."""
    if os.environ.get("GITHUB_ACTIONS") and "PYTEST_XDIST_WORKER" not in os.environ and config.pluginmanager.hasplugin("xdist"):
        config.option.numprocesses, config.option.dist = 4, "loadfile"


def pytest_make_parametrize_id(config, val, argname):
    """A case that is a random code gets a fixed name, so every worker lists the same tests."""
    if isinstance(val, str) and re.fullmatch(r"[\w-]{43}", val):   # secrets.token_urlsafe(32)
        return "random code"
    return None


@pytest.fixture(autouse=True)
def isolate_scan_limits(request):
    app_module = getattr(request.module, "app_module", None)
    if app_module is not None:
        app_module.app.state.work_budget = WorkBudget()

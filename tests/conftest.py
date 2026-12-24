"""Tests share the imported FastAPI instance. Isolate short-lived work limits."""

import os

import pytest

# Tests never download the real scam lists. test_feeds.py brings its own.
os.environ["REPORTIT_SCAM_LISTS"] = "off"

from threadline.admission import WorkBudget  # noqa: E402


def _fresh_limits(module):
    app_module = getattr(module, "app_module", None)
    if app_module is not None:
        app_module.app.state.work_budget = WorkBudget()


@pytest.fixture(autouse=True, scope="module")
def isolate_scan_limits_of_a_file(request):
    """What a file prepares once must not count the scans of the file before it."""
    _fresh_limits(request.module)


@pytest.fixture(autouse=True)
def isolate_scan_limits(request):
    _fresh_limits(request.module)

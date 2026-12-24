"""Tests share the imported FastAPI instance. Isolate short-lived work limits."""

import os

import pytest

# Tests never download the real scam lists. test_feeds.py brings its own.
os.environ["REPORTIT_SCAM_LISTS"] = "off"

from threadline.admission import WorkBudget  # noqa: E402


@pytest.fixture(autouse=True)
def isolate_scan_limits(request):
    app_module = getattr(request.module, "app_module", None)
    if app_module is not None:
        app_module.app.state.work_budget = WorkBudget()

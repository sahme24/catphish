"""Tests share the imported FastAPI instance. Isolate short-lived work limits."""

import pytest

from threadline.admission import WorkBudget


@pytest.fixture(autouse=True)
def isolate_scan_limits(request):
    app_module = getattr(request.module, "app_module", None)
    if app_module is not None:
        app_module.app.state.work_budget = WorkBudget()

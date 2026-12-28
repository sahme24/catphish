"""Loads app.py as it runs on somebody's own computer, next to the website's own
copy that every other test shares."""

import contextlib
import importlib.util
import os
import socket
import sys
import threading
import time
from pathlib import Path
from unittest import mock

import uvicorn
from fastapi.testclient import TestClient

from threadline import sandbox

ROOT = Path(__file__).resolve().parents[1]
HOME = "http://127.0.0.1:8080"
# Settings a developer's own shell may have.
_NOT_HERE = ("CATPHISH_DOMAIN", "CATPHISH_ALIASES", "OAUTH_REDIRECT_URL", "GOOGLE_CLIENT_ID", "REPORTIT_LOCAL_PUBLISHED",
             "MICROSOFT_CLIENT_ID", "REPORTIT_ADMIN_EMAILS", "ANTHROPIC_API_KEY", "REPORTIT_SMTP_USER")


def settings(database, **more):
    kept = {k: v for k, v in os.environ.items() if k not in _NOT_HERE}
    return {**kept, "REPORTIT_LOCAL": "on", "REPORTIT_DB_PATH": str(database), "REPORTIT_SCAM_LISTS": "off", **more}


def load(name, database, **more):
    spec = importlib.util.spec_from_file_location(name, ROOT / "app.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, settings(database, **more), clear=True), \
            mock.patch.dict(sys.modules, {name: module}):
        spec.loader.exec_module(module)
    return module


def browser(module, client=("127.0.0.1", 50000), **options):
    return TestClient(module.app, base_url=HOME, client=client, **options)


@contextlib.contextmanager
def running(module):
    """The address of a real server with this copy on it."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(module.app, host="127.0.0.1", port=port, log_level="warning", lifespan="off"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)


@contextlib.contextmanager
def quiet_home(database):
    """This copy with a made-up browser that writes down every visit, and with
    no way to the internet. Yields (module, visits)."""
    visits = []

    async def visit(url, **kwargs):
        visits.append(url)
        page = sandbox._blank_result()
        page.update(url=url, final_url=url, landed_on="parcel-help.example", status=200, text_length=50,
                    title="Track your parcel")
        return page

    class Session:
        async def __aenter__(self):
            return object()

        async def __aexit__(self, *gone):
            return None

    module = load("local_copy_in_a_browser", database)
    with mock.patch.dict(os.environ, settings(database, REPORTIT_CALLER_PER_MINUTE="1000",
                                              REPORTIT_WORK_PER_MINUTE="1000"), clear=True), \
            mock.patch("threadline.sms.reputation_findings", lambda *a, **k: []), \
            mock.patch("threadline.scanner.reputation_findings", lambda *a, **k: []), \
            mock.patch.multiple(sandbox, is_available=lambda: True, browser_session=Session, detonate_bounded=visit):
        module.app.state.work_budget = module.admission.WorkBudget()
        yield module, visits

"""CatPhish on somebody's own computer (REPORTIT_LOCAL=on)."""

import asyncio
import ipaddress
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import types
from concurrent.futures import ThreadPoolExecutor

import pytest
import requests
from starlette.websockets import WebSocketDisconnect

import app as website
import local_copy
from local_copy import HOME, ROOT
from quick_db import no_disk_wait
from threadline import agent, db, feeds, local, mailer, outcome, privacy, public_net, redirects, reputation, sandbox

SHOP, PERSONAL = "https://parcel-help.example/track", "https://parcel-help.example/confirm?token=abc123"
SMS = {"raw": f"Your parcel is waiting: {SHOP} or {PERSONAL}", "kind": "sms"}
LIVE = HOME.replace("http", "ws")    # the test client has another name for itself there
WARNING = ("The scammer's site will see your internet address and know the message was opened. "
           "Your computer and home network stay out of reach.")
THE_SITE = re.compile(r"catphishai\.com")


@pytest.fixture(scope="module")
def copy(tmp_path_factory):
    return local_copy.load("local_copy_of_app", tmp_path_factory.mktemp("local") / "first.db")


@pytest.fixture
def visits(copy, monkeypatch, tmp_path, request):
    """Every address outside that something tried to reach."""
    for name, value in local_copy.settings(tmp_path / "local.db").items():
        monkeypatch.setenv(name, value)
    for name in local_copy._NOT_HERE:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("REPORTIT_REDIRECTS", "on")
    monkeypatch.setenv("REPORTIT_CALLER_PER_MINUTE", "1000")
    monkeypatch.setenv("REPORTIT_WORK_PER_MINUTE", "1000")
    no_disk_wait(monkeypatch, request)
    db.init_db()
    monkeypatch.setattr(copy, "_LOCAL_PERSON", db.local_person())
    monkeypatch.setattr(copy, "_OPEN_CLAIMS", copy.open_link.Claims(copy._PLENTY, copy._PLENTY))
    copy.app.state.work_budget = copy.admission.WorkBudget()
    seen = types.SimpleNamespace(traced=[], opened=[], asked=[])

    def no_internet(self, method, url, **kwargs):
        seen.asked.append(url)
        raise requests.ConnectionError("no internet in tests")

    async def visit(url, **kwargs):
        if privacy.is_sensitive_link(url) and not kwargs.get("consented"):
            return sandbox.skipped_result(url, "parcel-help.example")
        seen.opened.append(url)
        page = sandbox._blank_result()
        page.update(url=url, final_url=url, landed_on="parcel-help.example", status=200, text_length=50, title="Parcel")
        return page

    class Session:
        async def __aenter__(self):
            return object()

        async def __aexit__(self, *gone):
            return None

    monkeypatch.setattr(requests.Session, "request", no_internet)
    monkeypatch.setattr(redirects, "trace_url", lambda url, kind="email": seen.traced.append(url))
    monkeypatch.setattr(reputation, "_redirect_job", lambda link, *a: seen.traced.append(link) or [])
    monkeypatch.setattr(sandbox, "is_available", lambda: True)
    monkeypatch.setattr(sandbox, "browser_session", Session)
    monkeypatch.setattr(sandbox, "detonate_bounded", visit)
    return seen


@pytest.fixture
def me(copy, visits):
    return local_copy.browser(copy)


# ---- way in 1: another website in the same browser -----------------------------

@pytest.mark.parametrize("host", [
    "evil.example", "evil.example:8080", "127.0.0.1", "localhost", "127.0.0.1:80", "127.0.0.1:8081", "localhost:3000",
    "127.0.0.1.evil.example:8080", "localhost.evil.example:8080", "192.168.1.20:8080", "0.0.0.0:8080", "[::1]:8080",
    "2130706433:8080", "127.1:8080", "127.0.0.1:8080@evil.example", "user@127.0.0.1:8080", "localhost.:8080",
    "127.0.0.1:08080x", "", ":8080", "catphishai.com"])
def test_a_name_that_is_not_ours_is_refused(me, host):
    """A website can point its own name at 127.0.0.1. The name gives it away."""
    for path in ("/scan", "/api/history", "/api/me", "/static/shared.js", "/healthz"):
        reply = me.get(path, headers={"Host": host})
        assert reply.status_code == 403 and reply.text == "Open CatPhish at http://127.0.0.1:8080"
    with pytest.raises(WebSocketDisconnect):
        with me.websocket_connect(LIVE + "/ws/scan", headers={"Host": host}):
            pass


def test_two_names_are_refused(copy, visits):
    client = local_copy.browser(copy)
    assert client.get("/scan", headers=[("Host", "127.0.0.1:8080"), ("Host", "evil.example")]).status_code == 403


@pytest.mark.parametrize("host", ["127.0.0.1:8080", "localhost:8080", "LOCALHOST:8080"])
def test_our_own_two_names_work(me, host):
    assert me.get("/scan", headers={"Host": host}).status_code == 200
    own = {"Host": host, "Origin": f"http://{host.lower()}"}
    assert me.post("/api/scan", json={**SMS, "offline": True}, headers=own).status_code == 200
    with me.websocket_connect(LIVE + "/ws/scan", headers=own) as ws:
        ws.send_json({**SMS, "offline": True})
        assert ws.receive_json()["type"] == "parse_started"


ELSEWHERE = [{"Origin": origin} for origin in (
    "https://evil.example", "http://evil.example:8080", "null", "", "http://localhost:3000", "http://127.0.0.1",
    "http://localhost:8080", "http://127.0.0.1:8080.evil.example", "https://catphishai.com", "file://",
    "chrome-extension://odannfdijmddamkgnfgodpklipcpimoo")] + [
    {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}]


@pytest.mark.parametrize("headers", ELSEWHERE, ids=str)
def test_another_page_can_change_nothing(copy, me, headers):
    me.post("/api/scan", json={**SMS, "offline": True})
    changing = {(method, re.sub(r"{[^}]*}", "x", route.path)) for route in copy.app.routes
                for method in getattr(route, "methods", None) or () if method not in ("GET", "HEAD", "OPTIONS")}
    assert ("POST", "/api/local/delete-history") in changing and len(changing) > 15
    for method, path in changing:
        reply = me.request(method, path, headers=headers, json={})
        assert reply.status_code == 403 and reply.text == "Use CatPhish's own page for this.", (method, path)
    for path in ("/ws/scan", "/ws/investigate"):
        with pytest.raises(WebSocketDisconnect):
            with me.websocket_connect(LIVE + path, headers=headers):
                pass
    assert len(me.get("/api/history").json()["scans"]) == 1


def test_no_page_elsewhere_may_read_an_answer(me):
    reply = me.get("/api/history", headers={"Origin": "https://evil.example"})
    assert not any(name.startswith("access-control") for name in reply.headers)
    assert me.get("/scan").headers["x-frame-options"] == "DENY"


# ---- way in 2: another device on the network -----------------------------------
# With Docker, tests/test_compose.py: compose.yaml publishes on 127.0.0.1 only.

STARTS = {
    "every address": ({}, "--host", "0.0.0.0"),
    "every IPv6 address": ({}, "--host", "::"),
    "a file others can open": ({}, "--uds", "{tmp}/catphish.sock"),
    "a setting": ({"UVICORN_HOST": "0.0.0.0"},),
    "docker's setting without docker": ({"REPORTIT_LOCAL_PUBLISHED": "127.0.0.1:8080"}, "--host", "0.0.0.0"),
    "a public server": ({"CATPHISH_DOMAIN": "scam-check.example"},),
    "this computer": ({},),
    "this computer again": ({},),    # by then there is a database
}


def _start(name, tmp):
    """Start the real server. (whether it opened its port, what it said, how it ended)"""
    settings, *listen = STARTS[name]
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = str(s.getsockname()[1])
    env = local_copy.settings(tmp / f"{name.removesuffix(' again')}.db", REPORTIT_SANDBOX="off", **settings)
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:app", "--port", port,
                               *[part.replace("{tmp}", str(tmp)) for part in listen]], cwd=ROOT, env=env,
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    said, up = [], False
    for line in server.stdout:
        said.append(line)
        if "Uvicorn running on" in line:
            up = True
            server.terminate()
    return up, "".join(said), server.wait(20)


@pytest.fixture(scope="module")
def starts(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("starts")
    first = [name for name in STARTS if not name.endswith("again")]
    with ThreadPoolExecutor(3) as pool:
        ended = dict(zip(first, pool.map(lambda name: _start(name, tmp), first)))
    return ended | {"this computer again": _start("this computer again", tmp)}


@pytest.mark.parametrize("name", list(STARTS)[:5])
def test_it_refuses_to_start_where_others_can_reach_it(starts, name):
    if "docker" in name and any(map(os.path.exists, local._CONTAINER_FILES)):
        pytest.skip("these tests run in a container")
    up, said, code = starts[name]
    assert not up and code != 0
    assert "it may only listen on 127.0.0.1" in said


@pytest.mark.parametrize("name", ["this computer", "this computer again"])
def test_it_starts_for_this_computer_only(starts, name):
    up, said, _ = starts[name]
    assert up, said


@pytest.mark.parametrize("told, container, believed", [
    ("127.0.0.1:8080", True, ("127.0.0.1", 8080)), ("localhost:9000", True, ("localhost", 9000)),
    ("127.0.0.1:8080", False, None), ("0.0.0.0:8080", True, None), ("192.168.1.20:8080", True, None),
    ("8080", True, None), (":8080", True, None), ("127.0.0.1", True, None), ("127.0.0.1:x", True, None), ("", True, None)])
def test_what_docker_publishes(monkeypatch, told, container, believed):
    monkeypatch.setenv("REPORTIT_LOCAL_PUBLISHED", told)
    monkeypatch.setattr(local, "_CONTAINER_FILES", (str(ROOT / "app.py"),) if container else ())
    assert local.published() == believed


def test_in_docker_the_published_port_counts(copy, visits, monkeypatch):
    monkeypatch.setenv("REPORTIT_LOCAL_PUBLISHED", "127.0.0.1:9000")
    monkeypatch.setattr(local, "_CONTAINER_FILES", (str(ROOT / "app.py"),))
    local.check_address()    # it listens on every address of the container
    client = local_copy.browser(copy, client=("172.18.0.1", 40000))
    assert client.get("/scan", headers={"Host": "127.0.0.1:9000"}).status_code == 200
    assert client.get("/scan", headers={"Host": "192.168.1.20:9000"}).status_code == 403


@pytest.mark.parametrize("address", ["192.168.1.7", "10.0.0.4", "fe80::1", "203.0.113.9", "testclient"])
def test_another_device_gets_no_answer(copy, visits, address):
    client = local_copy.browser(copy, client=(address, 40000))
    assert client.get("/scan").status_code == 403
    assert client.post("/api/scan", json=SMS).status_code == 403


# ---- way in 3: the website's own server, by mistake ----------------------------

@pytest.mark.parametrize("name", [*local._SERVER_SETTINGS, *local._SERVER_SWITCHES])
def test_it_refuses_to_start_as_a_public_server(tmp_path, name):
    database = tmp_path / "never.db"
    with pytest.raises(SystemExit) as stopped:
        local_copy.load("copy_on_a_server", database, **{name: "on"})
    assert name in str(stopped.value) and "didn't start" in str(stopped.value)
    assert not database.exists()


def test_it_refuses_a_database_with_other_peoples_accounts(monkeypatch, tmp_path):
    database = tmp_path / "people.db"
    monkeypatch.setenv("REPORTIT_DB_PATH", str(database))
    db.init_db()
    db.local_person()
    local.check_settings(database)
    db.upsert_email_user("someone@mail.example")
    with pytest.raises(SystemExit, match="accounts of people"):
        local.check_settings(database)


def test_an_empty_setting_is_no_server(monkeypatch, tmp_path):
    monkeypatch.setenv("CATPHISH_DOMAIN", "")    # what compose.yaml passes on at home
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "off")
    local.check_settings(tmp_path / "none.db")


def test_the_real_server_command_stops_too(starts):
    up, said, code = starts["a public server"]
    assert not up and code != 0 and "CATPHISH_DOMAIN" in said


# ---- one person, nothing of the website ----------------------------------------

def test_there_is_one_person(copy, me):
    who = me.get("/api/me").json()["user"]
    assert who["provider"] == "local" and who["email"] == who["name"] == ""
    assert db.local_person()["id"] == who["id"]    # the same one every time
    asked = me.get("/api/config").json()
    assert not (asked["google"] or asked["microsoft"] or asked["email"] or asked["iphone_shortcut"] or asked["extension_links"])
    assert not copy._is_owner(who)


@pytest.mark.parametrize("path", [
    "/login", "/auth/google", "/auth/google/callback", "/auth/microsoft", "/auth/email/start", "/auth/email/code",
    "/auth/extension", "/stats", "/api/admin/stats", "/api/admin/contact/erase", "/api/inbound/email", "/api/gmail/check",
    "/outlook", "/outlook/pane.html", "/outlook/check", "/api/contact", "/iphone", "/iphone/CatPhish-Quick-Check.shortcut",
    "/api/investigate", "/api/logout"])
def test_what_belongs_to_the_website_is_gone(me, path):
    for method in ("GET", "POST"):
        assert me.request(method, path, json={}, follow_redirects=False).status_code == 404, method


def test_no_email_is_ever_sent(monkeypatch, visits):
    monkeypatch.setenv("REPORTIT_SMTP_USER", "someone")
    monkeypatch.setenv("REPORTIT_SMTP_PASSWORD", "secret")
    assert not mailer.configured()
    monkeypatch.setenv("REPORTIT_LOCAL", "off")
    assert mailer.configured()


def test_the_scanner_is_the_front_page(me):
    assert me.get("/", follow_redirects=False).headers["location"] == "/scan"
    assert "<html data-local " in me.get("/scan").text and "<html data-local " in me.get("/history").text


def test_nobody_runs_out(copy, me, monkeypatch):
    assert {copy._AI_DAILY_LIMIT, copy._DEEP_DAILY_LIMIT, copy._AI_RETRY_LIMIT, copy._SERVER_AI_LIMIT,
            copy._SERVER_DEEP_LIMIT, copy._FEEDBACK_DAILY_LIMIT} == {copy._PLENTY}
    person = me.get("/api/me").json()["user"]["id"]
    monkeypatch.setattr(copy.ai, "is_configured", lambda: True)
    monkeypatch.setattr(copy.ai, "should_skip_ai", lambda case: False)
    monkeypatch.setattr(copy, "_ai_opinion", lambda *a, **k: (None, None))
    for _ in range(12):    # an account on the website has fewer
        assert me.post("/api/scan", json=SMS).json().get("ai_status") != "limit_reached"
    assert db.ai_usage(person)[0] == 12
    for number in range(30):
        assert copy._OPEN_CLAIMS.take(f"scan {number}", 0, 0, str(person)) == ""
        copy._OPEN_CLAIMS.finish(f"scan {number}", 0, True)


def test_the_work_slots_stay(copy):
    budget = copy.admission.WorkBudget()
    assert budget.slots == 2 and budget.per_caller


# ---- history -------------------------------------------------------------------

def test_deleting_all_history(me):
    me.post("/api/senders", json={"sender": "friend@mail.example", "list": "trusted"})
    found = me.post("/api/scan", json={"raw": "From: Zebrafinch <zebrafinch@mail.example>\nSubject: Quokka lunch\n\nHi."}).json()
    me.post("/api/feedback", json={"case_id": found["case_id"], "verdict": found["verdict"], "rating": "accurate"})
    assert len(me.get("/api/history").json()["scans"]) == 1
    assert me.post("/api/local/delete-history").json() == {"deleted": 1}
    assert me.get("/api/history").json() == {"scans": []}
    assert me.get("/api/my/stats").json()["scans"] == 0
    with sqlite3.connect(db._db_path()) as conn:
        assert conn.execute("SELECT count(*) FROM feedback").fetchone()[0] == 0
    # Gone from the disk as well, not only from the list.
    left = b"".join(file.read_bytes() for file in db._db_path().parent.glob("local.db*"))
    assert b"zebrafinch" not in left and b"Quokka" not in left
    assert [s["sender"] for s in me.get("/api/senders").json()["senders"]] == ["friend@mail.example"]
    assert me.post("/api/local/delete-history").json() == {"deleted": 0}


# ---- links stay closed until they are asked for --------------------------------

def _scan(me, live=False, **more):
    if not live:
        return me.post("/api/scan", json={**SMS, **more}).json()
    with me.websocket_connect(LIVE + "/ws/scan") as ws:
        ws.send_json({**SMS, **more})
        while (event := ws.receive_json())["type"] != "scan_complete":
            assert event["type"] != "sandbox_starting"
        return event["data"]


@pytest.mark.parametrize("live", [False, True])
def test_a_scan_opens_nothing_by_itself(me, visits, live):
    found = _scan(me, live)
    assert not visits.opened and not visits.traced
    assert not any("parcel-help.example/" in url for url in visits.asked)
    assert found["link_check"] is False
    assert {c["name"]: c["detail"] for c in found["checks"]}["Opening the links"] == \
        "We only open a link when you press its button."
    assert not any(s["to"] == "The linked websites" for s in found["left_device"])
    assert [(link["domain"], link["personal"]) for link in found["open_links"]["links"]] == \
        [("parcel-help.example", False), ("parcel-help.example", True)]


def test_a_screenshot_opens_nothing_either(copy, me, visits, monkeypatch):
    monkeypatch.setattr(copy.ocr, "is_available", lambda: True)
    monkeypatch.setattr(copy.ocr, "try_text", lambda image: SMS["raw"])
    reply = me.post("/api/scan/image", files={"file": ("shot.png", b"\x89PNG\r\n\x1a\n" + b"0" * 40, "image/png")})
    assert reply.status_code == 200 and reply.json()["link_check"] is False
    assert not visits.opened and not visits.traced


def test_the_warning_comes_once_word_for_word(me, visits):
    offer = _scan(me)["open_links"]
    ask = {"ticket": offer["ticket"], "link": 0}
    for _ in range(2):    # reading it is not a yes
        reply = me.post("/api/open-link", json=ask)
        assert reply.status_code == 428 and reply.json()["detail"]["message"] == WARNING
    assert not visits.opened
    reply = me.post("/api/open-link", json={**ask, "understood": True}).json()
    assert visits.opened == [SHOP]
    assert any(s == {"to": "The linked websites", "what":
                     "A visit from your internet address, so they know the message was opened."}
               for s in reply["case"]["left_device"])
    # The personal one next to it, and links in a later message, without asking again.
    again = me.post("/api/open-link", json={"ticket": reply["open_links"]["ticket"], "link": 1})
    assert again.status_code == 200 and visits.opened == [SHOP, PERSONAL]
    assert again.json()["open_links"]["links"][1]["opened"]
    assert me.post("/api/open-link", json={"ticket": _scan(me)["open_links"]["ticket"], "link": 0}).status_code == 200


def test_opening_links_on_every_scan_is_a_setting(me, visits):
    assert me.get("/api/config").json()["opens_links"] is False
    reply = me.post("/api/local/links", json={"on": True})
    assert reply.status_code == 428 and reply.json()["detail"]["message"] == WARNING
    assert me.get("/api/config").json()["opens_links"] is False
    assert me.post("/api/local/links", json={"on": True, "understood": True}).json() == {"opens_links": True}
    found = me.post("/api/scan", json=SMS).json()
    assert SHOP in visits.opened and SHOP in visits.traced and PERSONAL not in visits.opened + visits.traced
    assert "link_check" not in found
    assert me.post("/api/local/links", json={"on": False}).json() == {"opens_links": False}
    visits.opened.clear(), visits.traced.clear()
    _scan(me)
    assert not visits.opened and not visits.traced
    assert me.post("/api/local/links", json={"on": True}).json() == {"opens_links": True}    # read before


def test_an_offline_scan_offers_no_link(me, visits):
    assert "open_links" not in _scan(me, offline=True)


def test_every_link_is_named_even_without_a_button(copy, me, monkeypatch):
    monkeypatch.setattr(copy, "_LINKS_OFFERED", 2)
    many = {"raw": " ".join(f"https://shop{n}.example/a" for n in range(5)), "kind": "sms"}
    offer = me.post("/api/scan", json=many).json()["open_links"]
    assert len(offer["links"]) == 2 and len(offer["more"]) == 3


def test_an_investigation_opens_nothing_either(copy, visits, monkeypatch):
    """The AI agent asks for a page and for where a link goes."""
    refused = []

    async def investigate(case, open_page, on_step, api_key=None):
        for tool in ("trace_redirects", "open_in_sandbox"):
            _, _, failed = await agent.run_tool(tool, {"url": SHOP}, ["parcel-help.example"], open_page)
            refused.append(failed)
        assert (await open_page(SHOP))["error"] == "unavailable"
        raise ValueError("enough")

    async def send(kind, **payload):
        return True

    monkeypatch.setattr(agent, "investigate", investigate)
    monkeypatch.setattr(agent, "is_configured", lambda: True)
    found = local_copy.browser(copy).post("/api/scan", json=SMS).json()
    person = db.local_person()
    asyncio.run(copy._investigate(copy._signed_case(found["case_ticket"], person["id"]), person, None, False, send))
    assert refused == [True, True] and not visits.opened and not visits.traced


# ---- a link never leads into the home ------------------------------------------

INSIDE = {
    "host.docker.internal": "192.168.65.254", "gateway.docker.internal": "192.168.65.1",
    "kubernetes.docker.internal": "127.0.0.1", "vm.docker.internal": "192.168.65.3",
    "host.containers.internal": "192.168.127.254", "dns.docker.example": "192.168.65.7", "bridge.example": "172.17.0.1",
    "compose.example": "172.31.255.254", "proxy.docker.example": "192.168.65.2", "old-toolbox.example": "192.168.99.100",
    "router.example": "192.168.1.1", "mac.example": "fdc4:f303:9324::254", "resolver.example": "127.0.0.11"}


@pytest.mark.parametrize("name", INSIDE)
def test_the_computer_itself_stays_out_of_reach(monkeypatch, name):
    address = INSIDE[name]
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(family, socket.SOCK_STREAM, 6, "", (address, 80))])
    monkeypatch.setattr(socket, "create_connection", lambda *a, **kw: pytest.fail("it dialled"))
    assert not public_net.public_address(address)
    for port in (80, 443):
        with pytest.raises(PermissionError):
            public_net.public_ip(name, port)
    assert redirects.host_problem(name)
    monkeypatch.setattr(redirects.proxy_settings, "load", lambda: None)
    assert not redirects.trace_redirects(f"http://{name}/")["hops"] or \
        redirects.trace_redirects(f"http://{name}/")["stopped"] != "landed"


def test_dockers_own_ranges_are_refused_whole():
    for network in ("192.168.65.0/24", "192.168.127.0/24", "172.17.0.0/16", "172.31.0.0/16"):
        addresses = ipaddress.ip_network(network)
        assert not any(public_net.public_address(str(addresses[n])) for n in range(0, addresses.num_addresses, 85))


# ---- nothing goes to catphishai.com --------------------------------------------

def test_a_scan_with_everything_on_never_asks_the_website(copy, me, visits):
    me.post("/api/local/links", json={"on": True, "understood": True})
    for message in (SMS, {"raw": (ROOT / "samples" / "phish-0ffice365.eml").read_text(encoding="utf-8")}):
        assert me.post("/api/scan", json=message).status_code == 200
    assert visits.asked    # other services were asked, so the list isn't empty by accident
    assert not [url for url in visits.asked if "catphish" in url]


def test_the_code_names_the_website_only_where_it_reads_or_introduces_itself():
    named = {}
    for file in [ROOT / "app.py", *(ROOT / "threadline").rglob("*.py")]:
        lines = [line.strip() for line in file.read_text(encoding="utf-8").splitlines() if THE_SITE.search(line)]
        if lines:
            named[file.relative_to(ROOT).as_posix()] = lines
    assert named == {
        "app.py": ['default = _OUR_LISTINGS[browser] if _CANONICAL_HOST == "catphishai.com" else ""'],
        # What the register of websites and OpenRouter are told about who is asking.
        "threadline/reputation.py": ['_RDAP_HEADERS = {"User-Agent": "CatPhish/1.0 (+https://catphishai.com)",'],
        "threadline/openrouter.py": ['_REFERER = "https://catphishai.com"'],
        "threadline/stats.py": ["# A tag in a shared link, e.g. catphishai.com/?ref=linkedin. Only the tag is"]}
    assert not any(THE_SITE.search(source.url) for source in feeds.SOURCES)


def test_the_site_is_never_a_place_to_be_sent_to(copy, me):
    assert copy._CANONICAL_HOST is None
    for path in ("/", "/scan", "/history", "/dashboard", "/faq", "/guides", "/privacy", "/terms", "/architecture", "/api/history"):
        reply = me.get(path, follow_redirects=False)
        assert not THE_SITE.search(reply.headers.get("location", ""))
        assert not THE_SITE.search(reply.headers.get("content-security-policy", ""))


# ---- the website is as it was --------------------------------------------------

def test_the_website_has_none_of_this():
    assert website.LOCAL is False and website._LOCAL_PERSON is None
    paths = {route.path for route in website.app.routes if hasattr(route, "path")}
    assert not any(path.startswith("/api/local") for path in paths)
    assert not any(layer.cls is local.Guard for layer in website.app.user_middleware)
    assert website._visits_links() is True
    assert (website._AI_DAILY_LIMIT, website._DEEP_DAILY_LIMIT) != (website._PLENTY, website._PLENTY)
    assert website._OPEN_CLAIMS.per_person == 15 and website._OPEN_CLAIMS.everyone == 300


def test_the_websites_pages_are_not_marked():
    for page in (website.page_scan(), website.page_history()):
        assert b"<html data-local" not in page.body and b"<html lang" in page.body


def test_the_websites_tickets_and_words_are_as_they_were():
    run = outcome.Run(ai=outcome.AI_OFF, saved=True)
    case = website.scan(SMS["raw"], offline=True)
    state = website.open_link.pack(case, run, "nothing_found", [], "n", None)
    assert "at_home" not in json.dumps(state) and "on_request" not in json.dumps(state)
    shown = outcome.present(case, run)
    assert shown["left_device"][0]["to"] == "CatPhish's server"
    assert shown["checks"][-1]["detail"] == "This server has no AI set up."
    home = outcome.present(case, outcome.Run(ai=outcome.AI_OFF, saved=True, at_home=True))
    assert home["left_device"][0] == {"to": "CatPhish on this computer", "what":
                                      "The message and who sent it. We don't keep the message. "
                                      "The sender, subject and result are saved to your history."}
    assert "server" not in json.dumps([c for c in home["checks"] if c["name"] != "Known bad links"])

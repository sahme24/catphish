"""The release helper: zip checks, and store uploads that never publish."""
import base64
import hashlib
import hmac
import io
import json
import re
import shutil
import subprocess
import urllib.error
import zipfile
from pathlib import Path

import pytest

from tools import store_release as sr

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """A real build made by extension/package.sh in a copy of the extension."""
    copy = tmp_path_factory.mktemp("ext") / "extension"
    shutil.copytree(ROOT / "extension", copy, ignore=shutil.ignore_patterns("dist", "test", "__pycache__"))
    subprocess.run(["bash", str(copy / "package.sh")], check=True, capture_output=True)
    return copy


def test_verify_accepts_what_package_sh_builds(built):
    version = json.loads((built / "manifest.json").read_text())["version"]
    assert sr.verify(built / "dist", version, source=built) == version


def test_verify_refuses_the_wrong_version(built):
    with pytest.raises(sr.ReleaseError, match="expected 0.0.0"):
        sr.verify(built / "dist", "0.0.0", source=built)


def test_verify_refuses_a_changed_file(built, tmp_path):
    dist = tmp_path / "dist"
    shutil.copytree(built / "dist", dist)
    chrome, _, _ = sr.zips(dist)
    with zipfile.ZipFile(chrome) as old:
        files = {name: old.read(name) for name in old.namelist()}
    files["popup/popup.js"] += b"\n// extra"
    with zipfile.ZipFile(chrome, "w") as new:
        for name, data in files.items():
            new.writestr(name, data)
    with pytest.raises(sr.ReleaseError, match="popup/popup.js"):
        sr.verify(dist, source=built)


def _rezip(path, change):
    with zipfile.ZipFile(path) as old:
        files = {name: old.read(name) for name in old.namelist()}
    change(files)
    with zipfile.ZipFile(path, "w") as new:
        for name, data in files.items():
            new.writestr(name, data)


def test_the_chrome_build_leaves_out_the_optional_access(built):
    chrome, firefox, _ = sr.zips(built / "dist")
    with zipfile.ZipFile(chrome) as a, zipfile.ZipFile(firefox) as b:
        store, fox = json.loads(a.read("manifest.json")), json.loads(b.read("manifest.json"))
    assert not [key for key in store if key.startswith("optional")]
    assert store["permissions"] == ["storage"]
    assert fox["optional_permissions"] == ["scripting"]


def test_verify_refuses_a_chrome_manifest_that_drifted(built, tmp_path):
    dist = tmp_path / "dist"
    shutil.copytree(built / "dist", dist)
    chrome, _, _ = sr.zips(dist)

    def widen(files):
        manifest = json.loads(files["manifest.json"])
        manifest["optional_permissions"] = ["tabs"]
        files["manifest.json"] = json.dumps(manifest).encode()
    _rezip(chrome, widen)
    with pytest.raises(sr.ReleaseError, match="Chrome zip's manifest differs"):
        sr.verify(dist, source=built)


def test_verify_refuses_a_firefox_manifest_that_drifted(built, tmp_path):
    dist = tmp_path / "dist"
    shutil.copytree(built / "dist", dist)
    _, firefox, _ = sr.zips(dist)

    def widen(files):
        manifest = json.loads(files["manifest.json"])
        manifest["host_permissions"].append("<all_urls>")
        files["manifest.json"] = json.dumps(manifest).encode()
    _rezip(firefox, widen)
    with pytest.raises(sr.ReleaseError, match="Firefox manifest differs"):
        sr.verify(dist, source=built)


def test_compare_accepts_a_fresh_build_and_refuses_a_changed_one(built, tmp_path):
    # A second build of the same source has different zip bytes (file
    # times) but the same contents.
    again = tmp_path / "extension"
    shutil.copytree(built, again, ignore=shutil.ignore_patterns("dist"))
    subprocess.run(["bash", str(again / "package.sh")], check=True, capture_output=True)
    sr.compare(built / "dist", again / "dist")

    _, firefox, _ = sr.zips(again / "dist")
    _rezip(firefox, lambda files: files.update({"popup/popup.js": files["popup/popup.js"] + b"//x"}))
    with pytest.raises(sr.ReleaseError, match="popup/popup.js"):
        sr.compare(built / "dist", again / "dist")


def test_release_notes_come_from_the_listing():
    version = json.loads((ROOT / "extension/manifest.json").read_text())["version"]
    notes = sr.release_notes(version)
    assert notes.startswith("- ") and "## " not in notes
    assert sr.release_notes("0.0.0") == ""


def test_amo_token_is_signed_with_the_secret():
    token = sr.amo_jwt("user:1:2", "s3cret", now=1000)
    head, claims, signature = token.split(".")
    expected = hmac.new(b"s3cret", f"{head}.{claims}".encode(), hashlib.sha256).digest()
    assert base64.urlsafe_b64decode(signature + "==") == expected
    body = json.loads(base64.urlsafe_b64decode(claims + "=="))
    assert body["iss"] == "user:1:2" and body["exp"] - body["iat"] == 60 and body["jti"]


# --------------------------------------------------------------------------
# A fake network that records every call.


class Reply:
    def __init__(self, status=200, body=None, headers=None):
        self.status, self.headers = status, headers or {}
        self._body = json.dumps(body or {}).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeNet:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, req, timeout=None):
        key = (req.get_method(), req.full_url)
        self.calls.append((key, dict(req.header_items())))
        for (method, part), replies in self.routes.items():
            if method == key[0] and part in key[1]:
                reply = replies.pop(0) if len(replies) > 1 else replies[0]
                if isinstance(reply, Exception):
                    raise reply
                return reply
        raise AssertionError(f"unexpected call {key}")

    def urls(self):
        return [f"{method} {url}" for (method, url), _ in self.calls]


ENV = {
    "CHROME_CLIENT_ID": "cid", "CHROME_CLIENT_SECRET": "csecret", "CHROME_REFRESH_TOKEN": "rtoken",
    "CHROME_PUBLISHER_ID": "pub1",
    "AMO_JWT_ISSUER": "user:1:2", "AMO_JWT_SECRET": "asecret",
    "EDGE_PRODUCT_ID": "prod-1", "EDGE_CLIENT_ID": "eclient", "EDGE_API_KEY": "ekey",
}


def no_publish(net):
    for call in net.urls():
        assert ":publish" not in call, call
        assert not call.startswith("POST") or not call.rstrip("/").endswith("/submissions"), call


def test_chrome_uploads_a_draft_and_never_publishes(built):
    net = FakeNet({
        ("POST", "oauth2.googleapis.com/token"): [Reply(body={"access_token": "tok"})],
        ("POST", ":upload"): [Reply(body={"uploadState": "IN_PROGRESS"})],
        ("GET", ":fetchStatus"): [Reply(body={"lastAsyncUploadState": "IN_PROGRESS"}),
                                  Reply(body={"lastAsyncUploadState": "SUCCEEDED"})],
    })
    assert sr.chrome(built / "dist", ENV, opener=net, sleep=lambda s: None) == "SUCCEEDED"
    no_publish(net)
    upload = net.urls()[1]
    assert upload == ("POST https://chromewebstore.googleapis.com/upload/v2/publishers/pub1/items/"
                      f"{sr.CHROME_ITEM_ID}:upload")
    assert net.calls[1][1]["Authorization"] == "Bearer tok"


def test_chrome_reports_a_failed_upload(built):
    net = FakeNet({
        ("POST", "oauth2.googleapis.com/token"): [Reply(body={"access_token": "tok"})],
        ("POST", ":upload"): [Reply(body={"uploadState": "FAILED", "itemError": [{"error_detail": "bad"}]})],
    })
    with pytest.raises(sr.ReleaseError, match="FAILED"):
        sr.chrome(built / "dist", ENV, opener=net, sleep=lambda s: None)


def test_firefox_creates_a_version_for_review(built):
    net = FakeNet({
        ("POST", "/addons/upload/"): [Reply(body={"uuid": "u1", "processed": False})],
        ("GET", "/addons/upload/u1/"): [Reply(body={"uuid": "u1", "processed": True, "valid": True})],
        ("POST", "/versions/"): [Reply(201, {"version": "9.9.9", "file": {"status": "unreviewed"}})],
    })
    assert sr.firefox(built / "dist", ENV, opener=net, sleep=lambda s: None) == "unreviewed"
    assert net.urls()[-1] == "POST https://addons.mozilla.org/api/v5/addons/addon/catphish%40catphishai.com/versions/"
    assert all(headers["Authorization"].startswith("JWT ") for _, headers in net.calls)
    no_publish(net)


def test_firefox_stops_on_a_validation_error(built):
    net = FakeNet({
        ("POST", "/addons/upload/"): [Reply(body={"uuid": "u1", "processed": True, "valid": False,
                                                  "validation": {"messages": [{"type": "error", "message": "nope"}]}})],
    })
    with pytest.raises(sr.ReleaseError, match="nope"):
        sr.firefox(built / "dist", ENV, opener=net, sleep=lambda s: None)
    assert not any("/versions/" in url for url in net.urls())


def test_edge_uploads_to_the_draft_and_never_submits(built):
    base = "https://api.addons.microsoftedge.microsoft.com/v1/products/prod-1/submissions/draft/package"
    net = FakeNet({
        ("POST", "/draft/package"): [Reply(202, headers={"Location": "op-7"})],
        ("GET", "/operations/op-7"): [Reply(body={"status": "InProgress"}), Reply(body={"status": "Succeeded"})],
    })
    assert sr.edge(built / "dist", ENV, opener=net, sleep=lambda s: None) == "Succeeded"
    assert net.urls() == [f"POST {base}", f"GET {base}/operations/op-7", f"GET {base}/operations/op-7"]
    headers = net.calls[0][1]
    assert headers["Authorization"] == "ApiKey ekey" and headers["X-clientid"] == "eclient"
    no_publish(net)


def test_an_http_error_never_echoes_the_keys(built):
    error = urllib.error.HTTPError("https://x", 401, "no", {}, io.BytesIO(b'{"error":"invalid key"}'))
    net = FakeNet({("POST", "/draft/package"): [error]})
    with pytest.raises(sr.ReleaseError) as caught:
        sr.edge(built / "dist", ENV, opener=net, sleep=lambda s: None)
    assert "401" in str(caught.value) and "ekey" not in str(caught.value)


def test_missing_secrets_skip_cleanly(built, monkeypatch, capsys):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("EDGE_CLIENT_ID", "only-this-one")
    for store in sr.UPLOADERS:
        assert sr.main([store, str(built / "dist")]) == 0
    out = capsys.readouterr().out
    assert out.count("::notice title=") == 3
    assert "EDGE_PRODUCT_ID, EDGE_API_KEY" in out and "only-this-one" not in out


def test_workflow_never_calls_publish_and_pins_actions():
    workflow = (ROOT / ".github/workflows/release-extension.yml").read_text()
    for line in workflow.splitlines():
        if "uses:" in line:
            ref = line.split("uses:", 1)[1].split("#")[0].strip()
            assert len(ref.split("@", 1)[1]) == 40, line
    assert ":publish" not in workflow
    assert "environment: store-release" in workflow
    assert "contents: read" in workflow and not re.search(r":\s*write\b", workflow)
    # AMO can approve on its own, so only a hand-run with firefox ticked uploads there.
    firefox_step = workflow.split("- name: Firefox AMO (only when asked by hand)", 1)[1].split("- name:", 1)[0]
    assert "github.event_name == 'workflow_dispatch' && inputs.firefox" in firefox_step
    assert "compare dist --rebuilt extension/dist" in workflow

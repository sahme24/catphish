"""compose.yaml, which runs CatPhish on somebody's own computer, next to
deploy/docker-compose.yml, which runs the website. Read as plain lines, so
nothing has to be installed for it. Both files are written the same way."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    """{section: {name: {key: its lines}}} of a compose file. A line that sits
    anywhere else is an error, so nothing can hide from these tests."""
    found, section, name, key = {}, None, None, None
    for line in path.read_text(encoding="utf-8").splitlines():
        line = re.sub(r"(^|\s)#.*", "", line).rstrip()
        if not line:
            continue
        indent = len(line) - len(line.lstrip())
        words = line.strip()
        if indent == 0:
            section, _, value = words.partition(":")
            assert section not in found, line
            name, found[section] = None, value.strip() or {}
        elif indent == 2:
            name, _, value = words.partition(":")
            assert name not in found[section] and not value, line
            key, found[section][name] = None, {}
        elif indent == 4:
            key, _, value = words.partition(":")
            assert key not in found[section][name], line
            found[section][name][key] = [value.strip()] if value.strip() else []
        else:
            assert indent > 4 and key, line
            found[section][name][key].append(words)
    return found


HOME, WEBSITE = read(ROOT / "compose.yaml"), read(ROOT / "deploy" / "docker-compose.yml")


def test_the_containers_are_the_websites_without_the_front_door():
    assert set(HOME["services"]) == {"egress", "browser", "app"}
    assert HOME["name"] == "catphish-local"    # or its volumes could be the website's


@pytest.mark.parametrize("service", ["egress", "browser"])
def test_the_browser_side_is_locked_down_like_the_websites(service):
    home, website = dict(HOME["services"][service]), dict(WEBSITE["services"][service])
    assert home["build"] == ["context: .", "dockerfile: deploy/Dockerfile.browser", f"target: {service}"]
    assert website["build"] == ["context: ..", "dockerfile: deploy/Dockerfile.browser", f"target: {service}"]
    if service == "browser":    # the same file, seen from another folder
        website["security_opt"] = [o.replace("seccomp=./", "seccomp=./deploy/") for o in website["security_opt"]]
    for file in (home, website):
        for key in ("build", "restart"):
            file.pop(key)
    assert home == website


def test_the_limits_are_really_there():
    """The comparison above would also pass if both files lost them."""
    for service in ("egress", "browser"):
        limits = HOME["services"][service]
        assert limits["cap_drop"] == ["[ALL]"] and limits["read_only"] == ["true"]
        assert "no-new-privileges:true" in " ".join(limits["security_opt"])
        assert limits["mem_limit"] and limits["pids_limit"] and limits["cpus"]
    browser = HOME["services"]["browser"]
    assert browser["network_mode"] == ["none"] and "networks" not in browser
    assert browser["security_opt"][1] == "- seccomp=./deploy/browser-seccomp.json"
    assert (ROOT / "deploy" / "browser-seccomp.json").is_file()
    assert browser["tmpfs"] == ["- /tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777"]


def test_the_app_keeps_every_limit_the_websites_has():
    home, website = HOME["services"]["app"], WEBSITE["services"]["app"]
    for key in ("cap_drop", "cap_add", "security_opt", "read_only", "tmpfs", "mem_limit", "memswap_limit",
                "pids_limit", "cpus", "user", "network_mode", "privileged", "healthcheck"):
        assert home.get(key) == website.get(key), key
    # The sockets stay read-only, and nothing of the computer is mounted.
    assert home["volumes"] == ["- catphish-data:/data", "- browser-socket:/run/catphish:ro"]
    assert "env_file" not in home


def test_the_sockets_live_in_memory_like_the_websites():
    for volume in ("browser-socket", "outbound-socket"):
        assert HOME["volumes"][volume] == WEBSITE["volumes"][volume]
    assert "noexec" in " ".join(HOME["volumes"]["browser-socket"]["driver_opts"])


def test_only_this_computer_can_reach_it():
    """Other devices on the network: nothing is published on any other address."""
    published = {name: service["ports"] for name, service in HOME["services"].items() if "ports" in service}
    assert published == {"app": ['- "127.0.0.1:8080:8080"']}
    assert not any("network_mode" in service and service["network_mode"] != ["none"]
                   for service in HOME["services"].values())
    told = HOME["services"]["app"]["environment"]
    assert 'REPORTIT_LOCAL: "on"' in told and 'PORT: "8080"' in told
    assert 'REPORTIT_LOCAL_PUBLISHED: "127.0.0.1:8080"' in told    # what the app believes is what is true


def test_a_public_servers_settings_reach_the_app_so_it_can_refuse():
    assert "CATPHISH_DOMAIN: ${CATPHISH_DOMAIN:-}" in HOME["services"]["app"]["environment"]


def test_no_container_has_ipv6():
    """At home every device can have a public IPv6 address of its own."""
    assert HOME["networks"] == {"default": {"enable_ipv6": ["false"]}, "outbound": {"enable_ipv6": ["false"]}}

"""Exercise the outbound boundaries with fake providers and synthetic data."""
import asyncio
import json
import re
from types import SimpleNamespace

import pytest

from threadline import agent, ai, privacy, reputation
from threadline.models import UrlInfo


@pytest.mark.parametrize("suffix", [
    "unsubscribe/123", "?access_token=example", "magic-link/abc", "verify-email",
    "?action=resetPassword", "redirect?url=https%3A%2F%2Fexample.org%2Fopt-out",
    "?email=person%2540example.org", "a" * 40, "password-reset",
])
def test_action_and_personal_links_are_skipped(suffix):
    assert privacy.is_sensitive_link("https://example.org/" + suffix)


def test_regular_link_and_login_form_remain_eligible():
    assert not privacy.is_sensitive_link("https://example.org/login")
    assert not privacy.is_sensitive_link("https://example.org/shop?item=blue")


def test_guest_isolation_and_minimal_lookups(monkeypatch):
    for name in ("VT_API_KEY", "ABUSEIPDB_API_KEY", "HYBRID_ANALYSIS_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("URLHAUS_API_KEY", "test")
    monkeypatch.setenv("REPORTIT_REDIRECTS", "on")
    monkeypatch.setattr(reputation, "load_dotenv", lambda: None)
    monkeypatch.setattr(reputation, "_age_finding", lambda domain: None)
    visits, lookups = [], []
    monkeypatch.setattr(reputation, "_redirect_job", lambda url, *_: visits.append(url) or [])
    monkeypatch.setattr(reputation, "_urlhaus", lambda url, _: lookups.append(url))
    urls = [UrlInfo("https://example.org/" + suffix, "example.org", "")
            for suffix in ("news", "account?user=123", "unsubscribe", "page#private")]

    async def scan(guest):
        with privacy.guest_scan(guest):
            return await asyncio.to_thread(reputation.reputation_findings, "", urls)

    results = asyncio.run(scan(True))
    assert not visits
    assert lookups == [urls[0].url]
    assert any("withheld" in f.title for f in results)
    assert not privacy.is_guest_scan()
    asyncio.run(scan(False))
    assert urls[0].url in visits and urls[2].url not in visits


def test_redact_across_fields_and_defanged_links():
    brief = ai.case_brief({
        "headers": {"from": "Jane <jane@example.org>", "subject": "Account 123456"},
        "body_preview": "password: lavender, mobile +1 212 555 0188",
        "findings": [{"detail": "hxxps://example[.]org/private?name=Jane"}],
        "sandbox": [{"url": "https://example.org/private", "title": "jane@example.org"}],
    })
    for private in ("Jane", "jane", "private", "123456", "lavender", "0188"):
        assert private not in brief
    assert re.search(r"(?m)^Sender domain: example\.org$", brief)


def test_deep_investigation_keeps_urls_and_screenshots_local(monkeypatch):
    opened = []
    url = "https://example.org/customer/short"
    case = {"urls": [{"url": url, "domain": "example.org"}]}

    async def browser(link):
        opened.append(link)
        return {"url": link, "title": "Your code is 123456", "landed_on": "example.org",
                "screenshot": "PRIVATEJPEG", "observations": ["jane@example.org"]}

    async def create(**kwargs):
        messages = kwargs["messages"]
        if len(messages) == 1:
            assert "link-1" in str(messages) and "/customer" not in str(messages)
            actions = [SimpleNamespace(type="tool_use", name="open_in_sandbox",
                                       id=str(i), input={"url": target})
                       for i, target in enumerate(("link-1", "https://example.org/other"))]
            return SimpleNamespace(stop_reason="tool_use", content=actions)
        evidence = str(messages[-1])
        for private in ("PRIVATEJPEG", "123456", "/customer", "jane@"):
            assert private not in evidence
        verdict = json.dumps({"risk_score": 25, "confidence": "LOW", "summary": "Verify.",
                              "actions": ["Ask the sender."]})
        return SimpleNamespace(stop_reason="end_turn",
                               content=[SimpleNamespace(type="text", text=verdict)])

    monkeypatch.setattr(agent, "_api_key", lambda: "unused")
    monkeypatch.setattr(agent.anthropic, "AsyncAnthropic", lambda **_: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    result = asyncio.run(agent.investigate(case, browser))
    assert opened == [url]
    assert result["steps"][1]["failed"]


def test_refusal_is_not_a_completed_review(monkeypatch):
    monkeypatch.setattr(ai, "_client", lambda _: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(
            create=lambda **kwargs: SimpleNamespace(stop_reason="refusal")))))
    with pytest.raises(ValueError, match="declined"):
        ai.analyze_case({"kind": "email"})

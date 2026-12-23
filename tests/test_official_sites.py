"""A real company's own site is never called a copy of another company."""

import pytest

from threadline.scanner import scan
from threadline.stories import _COMPANIES, OPEN_SITES, TEXT_SITES
from threadline.urlscan import _BRAND_ASSETS, BRANDS, NAME_ONLY, analyze_url, match_brand

OFFICIAL = {*TEXT_SITES, *_COMPANIES, *OPEN_SITES, *_BRAND_ASSETS,
            *(site for names in (BRANDS, NAME_ONLY) for sites in names.values() for site in sites)}


def impersonates(host):
    return any("impersonates" in flag for flag in analyze_url(f"https://{host}/x").flags)


def test_no_official_site_is_called_a_copy():
    assert len(OFFICIAL) > 300
    called = [host for site in sorted(OFFICIAL) for host in (site, "www." + site, "track." + site) if impersonates(host)]
    assert called == []


@pytest.mark.parametrize("host", [
    "lnterac.example", "interac.example", "ontrac.net", "ontrac.example", "ontrac.com.evil-interac.example", "interrac.com",
    "apple.example", "apple.co.example", "appie-apple.co", "dhl.example", "dhl.de.dhl-parcel.example", "my-dhl.de"])
def test_look_alikes_are_still_caught(host):
    assert impersonates(host)


def test_a_name_built_on_a_courier_reads_as_before():
    assert match_brand("ontrac-pay.example") is None    # no company on our list is that close


def test_a_forged_sender_is_as_strong_as_before():
    case = scan("From: Bonus <noreply@dhl.de>\n\nWelcome to the casino", offline=True)
    assert any(f.title == "Domain impersonation" for f in case.findings)

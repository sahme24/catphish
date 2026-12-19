"""Copied-page checks (threadline/copied_page.py) on hand-made sandbox
results. The brand is invented, so no test names a real company's site.
The browser half is in test_copied_page_browser.py."""

import pytest

from threadline import copied_page, outcome, sandbox
from threadline.models import BAD, WARN
from threadline.privacy import is_sensitive_link
from threadline.sms import scan_sms

BANK = "maplecrestbank.test"


@pytest.fixture(autouse=True)
def invented_brand(monkeypatch):
    monkeypatch.setitem(copied_page.BRAND_DOMAINS, BANK, "maplecrest")
    monkeypatch.setitem(copied_page.DISPLAY_NAMES, "maplecrest", ("Maplecrest Bank",))


def _page(url="https://maplecrest-online.test/home", creds=True, **kw):
    result = sandbox._blank_result()
    host = url.split("/")[2]
    result.update({"url": url, "final_url": url,
                   "landed_on": ".".join(host.split(".")[-2:]),
                   "has_password_field": creds,
                   "credential_fields": ["password"] if creds else []})
    result.update(kw)
    return result


def _level(result):
    score, _ = sandbox._score(result)
    return "malicious" if score >= 55 else "suspicious" if score >= 25 else "none"


def _inputs(*names):
    return [["text" if n != "password" else "password", n, n, "", ""] for n in names]


# ----------------------------------------------------------- reading a page

def test_forms_are_read_only_when_they_ask_for_credentials():
    raw = {"forms": [
        {"target": "https://collector.test/next.php", "fields": _inputs("user", "password")},
        {"target": "https://elsewhere.test/search", "fields": _inputs("q")},
        {"target": "", "fields": _inputs("pin")},
        {"target": "mailto:drop@collector.test", "fields": _inputs("passwd")},
        {"target": "https://www.maplecrest-online.test/next", "fields": _inputs("password")},
    ]}
    read = copied_page.read_page(raw, "", "https://maplecrest-online.test/home",
                                 sandbox._collects_credentials)
    # Same site (empty or the page's own domain) is "", the search box is left out.
    assert read["form_targets"] == ["collector.test", "", "mailto:"]


@pytest.mark.parametrize("target,short", [
    ("javascript:void(0)", "javascript:"), ("about:blank", "about:"),
    ("data:text/html,x", "data:"), ("mailto:a@b.test", "mailto:"), ("ftp://x.test/", "bad:"),
    ("https://login.maplecrest-online.test/x", ""), ("https://other.test/x", "other.test")])
def test_form_targets_in_short(target, short):
    assert copied_page.form_target(target, "maplecrest-online.test") == short


def test_brand_files_are_counted_by_kind_and_host():
    raw = {"assets": [["image", f"https://www.{BANK}/logo.png"],
                      ["icon", f"https://{BANK}/favicon.ico"],
                      ["css", "https://maplecrest-online.test/site.css"],
                      ["script", "https://cdn.test/app.js"],
                      ["video", f"https://{BANK}/x"], "junk", ["image", 5]]}
    read = copied_page.read_page(raw, "", "https://maplecrest-online.test/",
                                 sandbox._collects_credentials)
    assert read["asset_count"] == 4
    assert read["brand_assets"] == [f"image www.{BANK}", f"icon {BANK}"]


def test_brand_named_in_title_and_logo_but_not_in_a_sign_in_with_button():
    read = copied_page.read_page({"logos": ["Maplecrest Bank logo"]},
                                 "Maplecrest Bank | Sign in", "https://x.test/",
                                 sandbox._collects_credentials)
    assert read["brand_named"] == ["title maplecrest", "logo maplecrest"]
    assert copied_page.named_brand("Acme | Sign in with Maplecrest Bank") == ""
    assert copied_page.named_brand("maplecrest bank") == ""    # not the name as written


def test_tricks_and_junk_from_the_page():
    read = copied_page.read_page({"rightClick": True, "statusBar": "yes", "forms": "x",
                                  "assets": None, "logos": [3]}, None, "",
                                 sandbox._collects_credentials)
    assert read["inspection_tricks"] == ["right_click"]
    assert read["form_targets"] == [] and read["brand_named"] == []
    assert copied_page.read_page("not a dict", "", "", sandbox._collects_credentials)[
        "asset_count"] == 0


# ----------------------------------------------------------------- the signs

def test_a_cloned_bank_login_posting_elsewhere_is_suspicious():
    result = _page(form_targets=["collector.test"], brand_named=["title maplecrest"])
    words = [w for w, _ in copied_page.signs(result)]
    assert any("another site, collector.test" in w for w in words)
    assert any("tab title says Maplecrest Bank" in w for w in words)
    assert _level(result) == "suspicious"


def test_the_real_logo_from_the_real_site_is_a_clone_sign():
    result = _page(asset_count=3, brand_assets=[f"image www.{BANK}", f"icon www.{BANK}"],
                   brand_named=["logo maplecrest"])
    words = " ".join(w for w, _ in copied_page.signs(result))
    assert f"Maplecrest Bank's own logo, pictures or styles straight from www.{BANK}" in words
    assert "its logo says Maplecrest Bank" in words
    assert _level(result) == "suspicious"


def test_everything_together_is_malicious():
    result = _page(form_targets=["mailto:"], brand_named=["title maplecrest"],
                   inspection_tricks=["popup", "status_bar", "right_click"])
    assert _level(result) == "malicious"
    result.update(threat_level="malicious", threat_signals=sandbox._score(result)[1],
                  copied_signs=[w for w, _ in copied_page.signs(result)])
    finding = sandbox.sandbox_finding(result, "hxxps://x")
    assert finding.severity == BAD and "by email" in finding.detail


def test_the_brand_on_its_own_site_shows_nothing():
    result = _page(f"https://www.{BANK}/signin", brand_named=["title maplecrest"],
                   form_targets=[f"login.{BANK}", ""],
                   brand_assets=[], asset_count=5)
    assert copied_page.signs(result) == []
    assert _level(result) == "none"


def test_a_small_business_login_on_its_own_site_shows_nothing():
    result = _page("https://login.harborcafe.test/", form_targets=[""],
                   asset_count=4, brand_assets=[f"script www.{BANK}"])
    assert copied_page.signs(result) == []


@pytest.mark.parametrize("weak", [
    {"form_targets": ["mailto:"]},
    {"form_targets": ["data:"]},
    {"form_targets": ["javascript:"]},
    {"form_targets": ["about:"]},
    {"inspection_tricks": ["right_click"]},
    {"inspection_tricks": ["popup"]},
    {"inspection_tricks": ["status_bar"]},
])
def test_one_weak_sign_alone_never_makes_a_page_suspicious(weak):
    result = _page("https://login.harborcafe.test/", **weak)
    assert len(copied_page.signs(result)) == 1
    assert _level(result) == "none"
    if weak.get("form_targets") not in (["mailto:"], ["data:"]):    # the two strong ones
        result["iframe_count"] = 1     # a robot check's frame adds 15 on its own
        assert _level(result) == "none"
    result["copied_signs"] = [w for w, _ in copied_page.signs(result)]
    assert sandbox.sandbox_finding(result, "hxxps://x") is None


def test_brand_files_or_name_without_a_form_count_for_little():
    news = _page("https://news.test/story", creds=False, brand_named=["title maplecrest"],
                 inspection_tricks=["right_click", "popup"])
    assert copied_page.signs(news) == []    # an article about the bank
    looks = _page("https://news.test/story", creds=False, asset_count=3,
                  brand_assets=[f"image {BANK}", f"icon {BANK}"])
    assert [p for _, p in copied_page.signs(looks)] == [copied_page.BRAND_ASSETS_ONLY]
    assert _level(looks) == "none"


def test_scripts_from_a_brand_are_never_a_copy_and_a_big_page_needs_a_big_share():
    scripts = _page(asset_count=2, brand_assets=[f"script {BANK}", f"script www.{BANK}"])
    assert copied_page.signs(scripts) == []
    big = _page(asset_count=40, brand_assets=[f"image {BANK}"])
    assert copied_page.signs(big) == []
    three = _page(asset_count=40, brand_assets=[f"image {BANK}", f"css {BANK}", f"icon {BANK}"])
    assert copied_page.signs(three)


def test_a_suspicious_copy_names_the_brand_in_the_finding():
    result = _page(form_targets=["collector.test"], brand_named=["title maplecrest"])
    score, signals = sandbox._score(result)
    result.update(threat_level="suspicious", threat_signals=signals,
                  copied_signs=[w for w, _ in copied_page.signs(result)])
    finding = sandbox.sandbox_finding(result, "hxxps://maplecrest-online[.]test/home")
    assert finding.severity == WARN and finding.weight == 15
    assert finding.title == "Landing page imitates Maplecrest Bank: maplecrest-online.test"
    assert "collector.test" in finding.detail


def test_real_brand_table_is_used():
    copied_page.BRAND_DOMAINS.pop(BANK)
    assert copied_page.brand_of("www.paypal.com") == "paypal"
    assert copied_page.brand_of("paypal.com.evil.test") == ""
    assert copied_page.named_brand("PayPal: Log in") == "paypal"


def test_the_new_fields_pass_the_worker_reply_check():
    from threadline import browser_rpc
    template = sandbox._blank_result()
    reply = _page("https://x.test/", form_targets=["a.test"], asset_count=3,
                  brand_assets=[f"image {BANK}"], brand_named=["title maplecrest"],
                  inspection_tricks=["popup"], copied_signs=["words"])
    reply.update(url="https://x.test/")
    assert browser_rpc._check_result(reply, "https://x.test/", template) is reply
    reply["asset_count"] = "3"
    with pytest.raises(ValueError):
        browser_rpc._check_result(reply, "https://x.test/", template)


# --------------------------------------------------------- what we checked

def _opening(results):
    case = scan_sms("See https://maplecrest-online.test/home", sender="12345", offline=True)
    for res in results:
        finding = sandbox.sandbox_finding(res, "hxxps://maplecrest-online[.]test/home")
        if finding:
            case.findings.append(finding)
    run = outcome.Run(sandbox=results, is_private_link=is_sensitive_link)
    return next(c for c in outcome.check_list(case, run) if c["name"] == "Opening the links")


def test_each_sign_is_named_in_plain_words_in_what_we_checked():
    result = _page(form_targets=["collector.test"], brand_named=["title maplecrest"])
    score, signals = sandbox._score(result)
    result.update(threat_level="suspicious", threat_signals=signals,
                  copied_signs=[w for w, _ in copied_page.signs(result)])
    check = _opening([result])
    assert check["status"] == outcome.HIT
    assert "Signs of a copied page: its sign-in form sends what you type to another " \
           "site, collector.test; its tab title says Maplecrest Bank" in check["detail"]


def test_a_weak_sign_is_shown_but_the_link_stays_clear():
    result = _page("https://login.harborcafe.test/", inspection_tricks=["right_click"])
    result["copied_signs"] = [w for w, _ in copied_page.signs(result)]
    check = _opening([result])
    assert check["status"] == outcome.DONE
    assert check["detail"].endswith("Small sign, not enough to warn about: turns off "
                                     "right-click, so the page is harder to look into.")


# ------------------------------------------------- regressions from review

@pytest.mark.parametrize("title", [
    "Apple Federal Credit Union | Sign in", "Royal Bank of Scotland - Log in",
    "First National Bank Online Banking", "Chase your goals at Peak Gym",
    "Desert Amazon Tours - Member login", "Economic Outlook 2027",
    "Amazon.ca Rewards Mastercard | Sign In", "Amazon.com Store Card - Login",
    "Amazon's Store Card - Log in"])
def test_a_brand_inside_another_name_is_not_the_brand(title):
    copied_page.BRAND_DOMAINS.pop(BANK)
    assert copied_page.named_brand(title) == ""


@pytest.mark.parametrize("title,brand", [
    ("Scotiabank Sign In", "scotiabank"), ("PayPal Login", "paypal"),
    ("PayPal: Log in to your account", "paypal"), ("RBC Royal Bank - Sign In", "rbc"),
    ("Chase Online - Logon", "chase"), ("Welcome to Netflix", "netflix"),
    ("Amazon.ca Sign In", "amazon"), ("Amazon.com: Sign in", "amazon")])
def test_a_brand_in_its_own_kind_of_title_is_still_found(title, brand):
    copied_page.BRAND_DOMAINS.pop(BANK)
    assert copied_page.named_brand(title) == brand


def test_another_name_containing_the_test_brand_with_a_robot_check_stays_clear():
    title = "Maplecrest Bank Community Credit Union | Online Banking"
    read = copied_page.read_page({}, title, "https://www.mbccu.test/", sandbox._collects_credentials)
    assert read["brand_named"] == []
    result = _page("https://www.mbccu.test/", iframe_count=1, form_targets=["bankvendor.test"])
    assert copied_page.signs(result) == [] and _level(result) == "none"


def test_posting_to_another_site_counts_only_beside_a_brand_sign():
    vendor = _page("https://login.harborcafe.test/", iframe_count=1,
                   form_targets=["harborcafe.bankvendor.test"])
    assert copied_page.signs(vendor) == [] and _level(vendor) == "none"
    clone = _page(form_targets=["collector.test"], brand_named=["title maplecrest"])
    assert any("collector.test" in w for w, _ in copied_page.signs(clone))


@pytest.mark.parametrize("service", ["harborcafe.okta.com", "tenant.auth0.com",
                                     "login.microsoftonline.com", "accounts.google.com",
                                     "harborcu.q2ebanking.com"])
def test_a_sign_in_service_is_never_another_site(service):
    result = _page(form_targets=[service], brand_named=["title maplecrest"])
    assert not any(service in w for w, _ in copied_page.signs(result))


def test_one_brand_picture_on_a_small_page_is_not_a_copy():
    result = _page("https://login.harborcafe.test/", asset_count=2,
                   brand_assets=[f"image {BANK}"])
    assert copied_page.signs(result) == [] and _level(result) == "none"


def test_a_card_issuer_named_after_a_brand_scores_as_before():
    # The card's real sign-in page, with its robot-check frame: only the
    # frame counts, as before the copied-page checks.
    copied_page.BRAND_DOMAINS.pop(BANK)
    for title in ("Amazon.ca Rewards Mastercard | Sign In", "Amazon.com Store Card - Login"):
        read = copied_page.read_page({}, title, "https://www.cardissuer.test/",
                                     sandbox._collects_credentials)
        result = _page("https://www.cardissuer.test/", iframe_count=1, **read)
        assert copied_page.signs(result) == []
        assert sandbox._score(result)[0] == 15


@pytest.mark.parametrize("attrs", [
    ["text", "shipping", "", "Shipping address", "shipping street-address"],
    ["text", "opinion", "opinion", "Your opinion", ""],
    ["text", "business_name", "business", "Business name", "organization"],
    ["text", "discard", "", "", ""], ["email", "email", "", "Email", "email"],
    ["text", "pinterest", "spinner", "", ""]])
def test_ordinary_shop_fields_are_not_credentials(attrs):
    assert sandbox._credential_names(attrs) == set()


@pytest.mark.parametrize("attrs,expected", [
    (["password", "pw", "", "", ""], {"password"}),
    (["text", "newPassword", "", "", ""], {"password"}),
    (["text", "passwd", "", "", ""], {"passwd"}),
    (["tel", "userPin", "", "PIN", ""], {"pin"}),
    (["text", "otp-code", "", "", "one-time-code"], {"otp"}),
    (["text", "cvv2", "", "CVV", "cc-csc"], {"cvv"}),
    (["text", "card_number", "", "Card number", "cc-number"], {"card", "cardnumber"}),
    (["text", "ssn", "", "", ""], {"ssn"}), (["text", "sin", "", "SIN", ""], {"sin"}),
    # Found on main too: the long names in camelCase and short codes joined to a word.
    (["text", "accountNumber", "", "", ""], {"accountnumber"}),
    (["text", "socialSecurityNumber", "", "", ""], {"socialsecurity"}),
    (["text", "passWord", "", "", ""], {"password"}),
    (["text", "PINCode", "", "", ""], {"pin"}),
    (["text", "otpcode", "", "", ""], {"otp"}),
    (["text", "creditcard", "", "", ""], {"card"}),
    (["text", "mpin", "", "", ""], {"pin"}), (["text", "tpin", "", "", ""], {"pin"}),
    (["text", "ipin", "", "", ""], {"pin"}), (["text", "last4ssn", "", "", ""], {"ssn"}),
    (["text", "giftcard", "", "", ""], {"card"}),
    (["text", "cardholdername", "", "", ""], {"card"})])
def test_credential_fields_are_still_found(attrs, expected):
    assert sandbox._credential_names(attrs) == expected


def test_a_shop_with_a_brand_logo_and_shipping_fields_is_not_a_sign_in():
    inputs = [["text", "shipping", "", "Shipping address", ""],
              ["text", "business", "", "Business name", ""]]
    assert not sandbox._collects_credentials(inputs)

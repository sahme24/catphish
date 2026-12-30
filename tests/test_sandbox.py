"""Sandbox batching: link ordering, skipped results, and the total time budget.

The budget tests use real asyncio sleeps rather than mocks, so they prove the
cancellation actually happens and not just that a function was called.
"""

import asyncio
import time
from types import SimpleNamespace

import pytest

from threadline.models import BAD, INFO, OK, WARN, ChainNode, UrlInfo
from threadline import ai, clickfix, sandbox
from threadline.open_link import is_known_page, is_profile, prioritize, targets
from threadline.sandbox import (_bounded, _observe_page, _score, acquire_within, chain_after_detonation,
                                detect_bot_challenge, run_with_budget,
                                sandbox_finding, skipped_result)
from threadline.urlscan import _registered_domain, analyze_url


def make_url(name, flags):
    return UrlInfo(url="https://" + name + "/", domain=name, defanged="hxxps://" + name + "/",
                   flags=flags)


def make_sleeper(seconds, value):
    async def job():
        await asyncio.sleep(seconds)
        return value
    return job


def make_failer():
    async def job():
        raise RuntimeError("this link blew up")
    return job


def make_tracker(seconds, running, peak):
    # Records how many jobs are running at the same moment, so a test can see
    # the concurrency limit being enforced rather than assuming it is.
    async def job():
        running.append(1)
        if len(running) > peak[0]:
            peak[0] = len(running)
        await asyncio.sleep(seconds)
        running.pop()
        return "done"
    return job


def make_cleaner(closed_log):
    # Stands in for a browser page: the real one closes its context in a
    # finally block, and the shared browser must not be shut down before that
    # has happened.
    async def job():
        try:
            await asyncio.sleep(5)
        finally:
            closed_log.append("closed")
    return job


def test_flagged_links_are_opened_before_clean_ones():
    # Only a few links get opened. If they went in email order, a phishing
    # link sitting behind five harmless footer links would never be looked at,
    # and an attacker who knew that could simply pad the message.
    urls = [make_url("logo.example", []), make_url("social.example", []),
            make_url("evil-login.example", ["high-abuse TLD .top"]),
            make_url("unsubscribe.example", [])]
    ordered = prioritize(urls)
    assert ordered[0].domain == "evil-login.example"


def test_prioritize_keeps_the_original_order_within_each_group():
    # The reorder is meant to be predictable. Shuffling links of equal weight
    # would make the same email open different links on different runs.
    urls = [make_url("a.example", []), make_url("b.example", ["flag"]),
            make_url("c.example", []), make_url("d.example", ["flag"])]
    ordered = prioritize(urls)
    names = []
    for url_info in ordered:
        names.append(url_info.domain)
    assert names == ["b.example", "d.example", "a.example", "c.example"]


def test_prioritize_leaves_an_all_clean_list_alone():
    # Most newsletters have no flagged links at all. Their order must come
    # back exactly as given, not scrambled by a sort that treats them as ties.
    urls = [make_url("x.example", []), make_url("y.example", []), make_url("z.example", [])]
    ordered = prioritize(urls)
    assert ordered[0].domain == "x.example"
    assert ordered[2].domain == "z.example"


def test_unknown_websites_get_a_turn_before_second_links_and_known_sites():
    # Email order: logo, social icons, three links to the shop, then the one
    # that matters. There is time for about three.
    links = ["https://shop.example/", "https://www.facebook.com/shop", "https://x.com/shop",
             "https://shop.example/a", "https://www.td.com/ca/en", "https://docs.google.com/forms/d/e/1/viewform",
             "https://parcel-help.example/pay"]
    urls = [UrlInfo(url=link, domain="", defanged="", flags=[]) for link in links]
    assert [u.url for u in prioritize(urls)] == [links[i] for i in (0, 5, 6, 1, 2, 3, 4)]


SAFE = [f"https://safe{n}.example/" for n in range(5)]


def _opened(*links):
    return [u.url for u in targets([analyze_url(link) for link in links], 5)]


@pytest.mark.parametrize("link", [
    "https://customervoice.microsoft.com/Pages/ResponsePage.aspx?f=1", "http://customervoice.microsoft.com/Pages/ResponsePage.aspx?f=1",
    "https://na4.docusign.net/Member/PowerFormSigning.aspx?f=1", "https://www.paypal.com/invoice/p/INV2-ABC",
    "https://l.facebook.com/l.php?u=https%3A%2F%2Fevil.example", "https://www.youtube.com/redirect?q=https://evil.example",
    "https://www.linkedin.com/redir/redirect?url=https://evil.example", "https://www.pinterest.com/offsite/?url=https://evil.example",
    "https://www.facebook.com/alice/posts/123456", "https://x.com/alice/status/123456", "https://www.facebook.com/l.PHP"])
def test_pages_anyone_can_make_on_a_big_site_keep_their_turn(link):
    assert link in _opened(link, *SAFE)


def test_a_second_link_waits_only_where_one_author_made_both():
    docs = ["https://docs.google.com/document/d/a", "https://docs.google.com/forms/d/e/b/viewform"]
    forms = ["https://www.microsoft.com/en-ca", "https://customervoice.microsoft.com/a", "https://customervoice.microsoft.com/b"]
    assert _opened(*docs, *SAFE) == docs + SAFE[:3]
    assert _opened(*forms, *SAFE) == forms[1:] + SAFE[:3]
    # Two websites, though their names end the same.
    for end in ("ca.", "edu.au", "free-host.example"):
        both = [f"https://one.{end}/a", f"https://two.{end}/b"]
        assert _opened(*both, *SAFE) == both + SAFE[:3]
    assert _opened("https://shop.example/a", "https://www.shop.example/b", *SAFE) == ["https://shop.example/a"] + SAFE[:4]


@pytest.mark.parametrize("url, known", [
    ("https://www.td.com/ca/en/personal-banking", True), ("http://td.com", True), ("https://www.facebook.com/shop", True),
    ("https://td.com/ca/en/?utm_source=mail", True), ("https://www.canadapost-postescanada.ca/cpc/en/home.page", True),
    # Anything that can name another address, or lead to somebody else's page.
    ("https://www.bmo.com/redirect?u=https%3A%2F%2Fevil.example", False), ("https://www.td.com/go/evil.example", False),
    ("https://www.td.com//evil.example/a", False), ("https://www.td.com/a%2Fb", False), ("https://www.td.com/a#b", False),
    ("https://www.td.com:8443/a", False), ("https://me@www.td.com/a", False), ("https://click.td.com/x", False),
    ("https://www.td.com.evil.example/a", False), ("https://www.paypal.com/invoice/p/INV2-ABC", False),
    ("https://www.paypal.com./invoice/p/INV2-ABC", False), ("https://www.facebook.com./alice/posts/123", False),
    ("https://www.facebook.com/alice/posts/123", False), ("https://fb.com/alice/posts/123", False),
    ("https://www.icloud.com/shortcuts/abc", False), ("https://www.dropbox.com/scl/fi/abc", False),
    ("https://shop.example/", False), ("", False), (None, False), ("https://[", False),
    ("https://www.td.com/ca/en/personal-banking;jsessionid=1", False), ("https://www.td.com/ca/en/personal-banking;", False)])
def test_only_an_address_that_says_it_all_is_a_known_page(url, known):
    assert is_known_page(url) is known


def test_a_personal_link_never_takes_a_turn_from_one_we_can_open():
    links = ["https://shop.example/unsubscribe?u=1", "https://shop.example/confirm?token=1",
             "https://shop.example/sale", "https://other.example/"]
    urls = [UrlInfo(url=link, domain="", defanged="", flags=["odd"] if "confirm" in link else [])
            for link in links]
    assert [u.url for u in prioritize(urls)] == [links[i] for i in (2, 3, 1, 0)]


@pytest.mark.parametrize("url", [
    "https://www.facebook.com/canadapost", "http://m.facebook.com/shop", "https://x.com/canadapostcorp",
    "https://twitter.com/Carleton_U?utm_source=mail&utm_medium=email", "https://www.instagram.com/shop/",
    "https://ca.linkedin.com/in/jo-smith", "https://www.linkedin.com/company/canada-post/",
    "https://www.youtube.com/@canadapost", "https://www.youtube.com/channel/UC12_ab-CD",
    "https://www.tiktok.com/@canadapost", "https://www.pinterest.com/canadapost/", "https://www.threads.net/@shop"])
def test_a_visit_is_never_spent_on_a_social_profile(url):
    assert is_profile(url)
    link, other = analyze_url(url), analyze_url("https://shop.example/")
    assert targets([link, other], 5) == [other]
    link.flags.append("the text names another website")
    assert targets([link, other], 5) == [link, other]


@pytest.mark.parametrize("url", [
    # Posts, short links and forwarders: anyone can make one.
    "https://facebook.com/alice/posts/123", "https://www.facebook.com/photo.php", "https://x.com/alice/status/1",
    "https://www.instagram.com/p/Cxyz/", "https://www.youtube.com/watch?v=abc", "https://youtu.be/abc",
    "https://vm.tiktok.com/ZMabc123/", "https://pin.it/abc", "https://lnkd.in/abc",
    "https://l.facebook.com/l.php?u=https%3A%2F%2Fevil.example", "https://www.youtube.com/redirect?q=https://evil.example",
    "https://www.pinterest.com/offsite/?url=https://evil.example", "https://www.linkedin.com/redir/redirect?url=x",
    # Only dressed up as one. The last letters here aren't the ones they look like.
    "https://tw\u0131tter.com/shop", "https://p\u0131nterest.com/shop", "https://t\u0131ktok.com/@shop",
    "https://in\u017ftagram.com/shop", "https://facebook.com.evil.example/shop", "https://evilfacebook.com/shop", "https://x.com:8080/alice",
    "https://user@facebook.com/shop", "https://www.facebook.com/shop?next=https://evil.example",
    "https://www.facebook.com/shop#/alice/posts/123", "https://evil.x.com/shop", "ftp://x.com/shop",
    "https://www.facebook.com/", "javascript:alert(1)", "https://[", "", None,
    "https://www.facebook.com/shop;x", "https://www.facebook.com/shop;"])
def test_only_a_plain_profile_page_is_left_out(url):
    assert not is_profile(url)


def test_plain_http_is_a_warning_sign_only_on_a_page_we_do_not_know():
    links = ["http://www.td.com/ca/en", "https://shop.example/", "http://parcel-help.example/pay"]
    assert [u.url for u in prioritize([analyze_url(link) for link in links])] == [links[i] for i in (2, 1, 0)]


def test_a_link_nobody_can_read_still_gets_a_place():
    urls = [UrlInfo(url=link, domain="", defanged="", flags=[]) for link in ("http://[", "", "https://a.example/")]
    assert len(prioritize(urls)) == 3 and prioritize(urls)[0].url == "https://a.example/"


def test_prioritize_does_not_change_the_list_it_was_given():
    # The case still holds its links in the order they were found. Reordering
    # that list in place would quietly change what the results page shows.
    urls = [make_url("a.example", []), make_url("b.example", ["flag"])]
    prioritize(urls)
    assert urls[0].domain == "a.example"


def test_prioritize_rejects_a_non_list():
    # A tuple or None here would loop happily and return something wrong
    # far from the cause; failing at the door names the real mistake.
    raised = False
    try:
        prioritize(None)
    except ValueError:
        raised = True
    assert raised


def test_skipped_result_says_the_link_was_not_opened():
    # A link that ran out of time must not look like a link that was checked
    # and found clean. The result has to carry a clear "skipped" marker.
    result = skipped_result("https://a.example/", "a.example")
    assert result["error"] == "skipped"
    assert result["landed_on"] == "a.example"
    assert result["screenshot"] is None


def test_skipped_result_never_raises_a_finding():
    # The result goes through the same scoring path as a real one. If a link
    # that was never opened produced a warning, an empty result would be
    # reported as a threat.
    result = skipped_result("https://a.example/", "a.example")
    assert sandbox_finding(result, "hxxps://a.example/") is None


def test_skipped_result_rejects_non_text():
    # url and domain are written straight into the case. A wrong type would
    # be stored and only blow up later when the report is rendered.
    raised = False
    try:
        skipped_result(None, "a.example")
    except ValueError:
        raised = True
    assert raised


def test_budget_lets_fast_jobs_finish_and_returns_their_indexes():
    # The ordinary case: when everything finishes inside the budget nothing
    # should be skipped, and every job should be reported as finished.
    jobs = [make_sleeper(0.01, "a"), make_sleeper(0.02, "b"), make_sleeper(0.03, "c")]
    finished, skipped, aborted = asyncio.run(run_with_budget(jobs, 2, 5))
    assert sorted(finished) == [0, 1, 2]
    assert skipped == []
    assert aborted is False


def test_budget_cancels_a_slow_job_instead_of_waiting_for_it():
    # This is the bug that made scans run for a minute: the batch waited for
    # every link. A job that would take 5s must be cut off at the budget and
    # reported as skipped, while the fast one still counts.
    jobs = [make_sleeper(0.01, "fast"), make_sleeper(5, "slow")]
    started = time.time()
    finished, skipped, aborted = asyncio.run(run_with_budget(jobs, 2, 0.4))
    elapsed = time.time() - started
    assert finished == [0]
    assert skipped == [1]
    assert elapsed < 2.0


def test_budget_bounds_the_whole_batch_not_each_job():
    # Six slow jobs two at a time would take 9s if each were allowed its full
    # time. The budget is on the total, so the batch must stop near 0.4s no
    # matter how many jobs are queued behind.
    jobs = []
    for number in range(6):
        jobs.append(make_sleeper(3, number))
    started = time.time()
    finished, skipped, aborted = asyncio.run(run_with_budget(jobs, 2, 0.4))
    elapsed = time.time() - started
    assert finished == []
    assert len(skipped) == 6
    assert elapsed < 2.0


def test_budget_reports_never_started_jobs_as_skipped():
    # With one slot and a slow first job, the rest never even start. They
    # still have to appear as skipped, or they would vanish from the results
    # as though the link had never been in the email.
    jobs = [make_sleeper(5, "a"), make_sleeper(5, "b"), make_sleeper(5, "c")]
    finished, skipped, aborted = asyncio.run(run_with_budget(jobs, 1, 0.3))
    assert finished == []
    assert skipped == [0, 1, 2]


def test_budget_respects_the_concurrency_limit():
    # Three browser pages at once pushed the production box into swapping and
    # made a scan three times slower, so the limit has to actually hold.
    running = []
    peak = [0]
    jobs = []
    for number in range(6):
        jobs.append(make_tracker(0.05, running, peak))
    asyncio.run(run_with_budget(jobs, 2, 5))
    assert peak[0] == 2


def test_budget_runs_cleanup_in_cancelled_jobs():
    # Each real job closes its browser context in a finally block. If a
    # cancelled job skipped that, the contexts would leak and the shared
    # browser would be shut down underneath them.
    closed = []
    jobs = [make_cleaner(closed), make_cleaner(closed)]
    asyncio.run(run_with_budget(jobs, 2, 0.3))
    assert closed == ["closed", "closed"]


def test_budget_ends_its_jobs_when_the_person_leaves():
    # Leaving cancels the whole batch. The pages must be closed before the
    # place is handed to the next person, not some time later.
    closed = []

    async def visit():
        try:
            await asyncio.sleep(30)
        finally:
            await asyncio.sleep(0.05)
            closed.append("closed")

    async def leave():
        batch = asyncio.create_task(run_with_budget([visit, visit], 2, 20))
        await asyncio.sleep(0.05)
        batch.cancel()
        await asyncio.gather(batch, return_exceptions=True)
        assert batch.cancelled()
        return list(closed)

    assert asyncio.run(leave()) == ["closed", "closed"]


def test_budget_survives_a_job_that_raises():
    # One link crashing the page must not take the whole scan down or hide
    # the links that did work. The failed one is simply in neither list.
    jobs = [make_failer(), make_sleeper(0.01, "ok")]
    finished, skipped, aborted = asyncio.run(run_with_budget(jobs, 2, 5))
    assert finished == [1]
    assert skipped == []


def test_budget_stops_everything_when_the_callback_says_stop():
    # The streaming endpoint returns False when the phone has gone away.
    # Carrying on opening links for someone who has left wastes the only CPU
    # the server has, so the remaining jobs must be cancelled.
    async def stop_after_first(index, value):
        return False

    jobs = [make_sleeper(0.01, "first"), make_sleeper(5, "b"), make_sleeper(5, "c")]
    started = time.time()
    finished, skipped, aborted = asyncio.run(
        run_with_budget(jobs, 3, 5, stop_after_first))
    elapsed = time.time() - started
    assert aborted is True
    assert finished == [0]
    assert skipped == [1, 2]
    assert elapsed < 2.0


def test_budget_callback_sees_each_result_as_it_finishes():
    # The scanner streams each link to the phone the moment it completes, so
    # the callback has to receive the job's own return value, not a batch at
    # the end.
    seen = []

    async def record(index, value):
        seen.append(value)
        return True

    jobs = [make_sleeper(0.01, "x"), make_sleeper(0.02, "y")]
    asyncio.run(run_with_budget(jobs, 2, 5, record))
    assert sorted(seen) == ["x", "y"]


def test_budget_with_no_jobs_returns_empty_results():
    # An email with no links reaches this with an empty list. It must hand
    # back empty results rather than raising or waiting out the budget.
    started = time.time()
    finished, skipped, aborted = asyncio.run(run_with_budget([], 2, 5))
    assert finished == []
    assert skipped == []
    assert aborted is False
    assert time.time() - started < 1.0


def test_budget_rejects_bad_settings():
    # These come from environment variables. A zero or negative value would
    # either cancel everything instantly or never time out, and a typo should
    # fail loudly at the call, not turn into a mysterious empty scan.
    bad_calls = [
        ([], 0, 5),
        ([], 2, 0),
        ([], 2, -1),
        ([], True, 5),
        ([], 2, "20"),
        (None, 2, 5),
    ]
    for jobs, concurrency, budget in bad_calls:
        raised = False
        try:
            asyncio.run(run_with_budget(jobs, concurrency, budget))
        except ValueError:
            raised = True
        assert raised, "accepted " + repr((jobs, concurrency, budget))


def test_skipped_result_can_say_the_browser_was_unavailable():
    # "Ran out of time" and "the browser could not start" are different
    # problems. Reporting both as a time limit would send someone looking
    # for a slow link when the real fault is the server.
    result = skipped_result("https://a.example/", "a.example", "unavailable")
    assert result["error"] == "unavailable"


def test_skipped_result_rejects_an_unknown_reason():
    # The reason ends up in the page text. A typo that slipped through would
    # show a blank or misleading explanation, so only the two real reasons
    # are accepted.
    raised = False
    try:
        skipped_result("https://a.example/", "a.example", "gremlins")
    except ValueError:
        raised = True
    assert raised


def test_bounded_returns_the_result_when_the_step_finishes_in_time():
    # Cleanup steps are wrapped in this. When they work normally their
    # result must come straight through untouched.
    value = asyncio.run(_bounded(make_sleeper(0.01, "closed")(), 5, "test step"))
    assert value == "closed"


def test_bounded_gives_up_on_a_step_that_never_finishes():
    # This is the guard against the hang seen in production: closing a page
    # that has stopped responding waits forever. The step has to be abandoned
    # after its deadline so the scan can carry on and return a result.
    started = time.time()
    value = asyncio.run(_bounded(make_sleeper(30, "never")(), 0.3, "stuck step"))
    assert value is None
    assert time.time() - started < 3.0


def test_bounded_swallows_a_failing_step():
    # A cleanup call that raises (browser already gone, driver crashed) must
    # not turn a finished scan into an error. It is logged and walked past.
    value = asyncio.run(_bounded(make_failer()(), 5, "failing step"))
    assert value is None


def test_acquire_within_takes_a_free_slot():
    # The ordinary case: nobody else is scanning, so the slot is available
    # immediately and the scan must not be delayed at all.
    async def run():
        gate = asyncio.Semaphore(1)
        got = await acquire_within(gate, 1)
        return got
    assert asyncio.run(run()) is True


def test_acquire_within_gives_up_when_the_slot_stays_taken():
    # If another scan is holding the browser for too long, waiting forever
    # would freeze this one. After the wait it has to report failure so the
    # links can be marked "not opened" and the scan can finish.
    async def run():
        gate = asyncio.Semaphore(1)
        await gate.acquire()
        started = time.time()
        got = await acquire_within(gate, 0.3)
        return got, time.time() - started
    got, elapsed = asyncio.run(run())
    assert got is False
    assert elapsed < 2.0


def test_acquire_within_gets_the_slot_when_it_frees_up_in_time():
    # A short queue is the normal busy case: one scan finishes while another
    # waits. The waiting scan must take the slot, not give up early.
    async def run():
        gate = asyncio.Semaphore(1)
        await gate.acquire()

        async def free_it_soon():
            await asyncio.sleep(0.1)
            gate.release()

        asyncio.ensure_future(free_it_soon())
        return await acquire_within(gate, 2)
    assert asyncio.run(run()) is True


def test_the_gate_makes_two_batches_take_turns():
    # One scan's Chromium already fills the production VM. Two scans at the
    # same moment must therefore never have their browsers open together, so
    # at no point may more than one batch be inside the gate.
    inside = []
    peak = [0]

    async def batch(gate):
        got = await acquire_within(gate, 5)
        assert got is True
        inside.append(1)
        if len(inside) > peak[0]:
            peak[0] = len(inside)
        await asyncio.sleep(0.1)
        inside.pop()
        gate.release()

    async def run():
        gate = asyncio.Semaphore(1)
        await asyncio.gather(batch(gate), batch(gate), batch(gate))

    asyncio.run(run())
    assert peak[0] == 1


def test_acquire_within_rejects_bad_arguments():
    # These come straight from configuration. A negative wait or the wrong
    # object should fail loudly at the call rather than hang or crash later.
    async def run(gate, seconds):
        return await acquire_within(gate, seconds)

    bad_calls = [(None, 1), ("gate", 1), (asyncio.Semaphore(1), -1),
                 (asyncio.Semaphore(1), "5")]
    for gate, seconds in bad_calls:
        raised = False
        try:
            asyncio.run(run(gate, seconds))
        except ValueError:
            raised = True
        assert raised, "accepted " + repr((gate, seconds))


def test_the_ai_call_has_a_bounded_timeout():
    # The SDK's own default is ten minutes with retries, so a single slow
    # response could keep a scan on screen for half an hour. The limit has to
    # stay short enough that the heuristic verdict is returned instead.
    assert 0 < ai.API_TIMEOUT_S <= 60


def test_sandbox_browser_never_contacts_a_private_address():
    # The sandbox opens links chosen by scammers. A link to localhost (or to
    # the cloud metadata address, or a home router) must be refused by the
    # browser BEFORE it connects, or the page's contents would be
    # screenshotted back to whoever scanned it. A real server on localhost
    # proves it: it must receive zero requests.
    import http.server
    import threading

    import pytest

    from threadline import sandbox

    if not sandbox.is_available():
        # Plain skip, not a silent pass: CI machines without Chromium
        # report this test as skipped rather than as checked.
        pytest.skip("Chromium is not installed here")

    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<html><body>internal admin page</body></html>")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = "http://127.0.0.1:%d/admin" % server.server_address[1]
        result = asyncio.run(sandbox.detonate(url, timeout_ms=10000))
    finally:
        server.shutdown()
        server.server_close()

    assert hits == []
    assert result["screenshot"] is None
    assert result["error"].startswith("blocked")
    assert result["blocked_hosts"] == ["127.0.0.1"]


# --------------------------------------------------------------------------
# chain_after_detonation: the attack chain describes what the sandbox saw
# --------------------------------------------------------------------------

def email_chain():
    return [ChainNode("Sender", "spoofed", BAD),
            ChainNode("Auth Check", "pass", OK),
            ChainNode("Embedded Link", "reset", WARN),
            ChainNode("Redirect", "not traced", INFO),
            ChainNode("Landing Page", "not visited", INFO)]


def page(landed_on, level="none", cross_domain=False, redirects=None, error=""):
    result = skipped_result("https://" + landed_on, landed_on)
    result["error"] = error
    result["threat_level"] = level
    result["cross_domain"] = cross_domain
    result["redirects"] = redirects or []
    return result


def test_chain_shows_where_a_redirect_actually_landed():
    # The bug this fixes: a scan that followed a link and screenshotted the
    # landing page still told the user "Redirect: not traced".
    chain = chain_after_detonation(email_chain(), [page("evil.example", "malicious", True)])
    assert chain[3].sub == "to evil.example"
    assert chain[3].severity == BAD
    assert chain[4].sub == "credential trap"
    assert chain[4].severity == BAD


@pytest.mark.parametrize("host, level", [
    ("parcel-help.example", "malicious"), ("www.facebook.com", "none"), ("ca.linkedin.com", "none"), ("x.com", "none"),
    ("www.canadapost-postescanada.ca", "none"), ("netflix.com", "none"), ("facebook.com.example", "malicious"),
    # Anyone can put a form on these, whatever company runs them.
    ("docs.google.com", "malicious"), ("customervoice.microsoft.com", "malicious"), ("forms.office.com", "malicious")])
def test_a_sign_in_box_is_a_trap_only_where_it_does_not_belong(host, level):
    page = {**skipped_result("https://short.example/a", _registered_domain(host)), "final_url": f"https://{host}/a",
            "has_password_field": True, "credential_fields": ["password"], "cross_domain": True, "iframe_count": 1}
    score, signals = _score(page)
    assert ("malicious" if score >= 55 else "none" if score < 25 else "suspicious") == level
    assert any("credential" in s for s in signals) is (level == "malicious")
    # Nobody's own sign-in page comes over plain http.
    assert _score({**page, "insecure": True})[0] >= 55


def test_chain_does_not_colour_a_normal_tracked_link():
    # Newsletter links bounce through a click tracker to the real site. That
    # hop is normal, so it must not paint the chain amber on a clean email.
    chain = chain_after_detonation(email_chain(), [page("ubereats.com", "none", True)])
    assert chain[3].severity == INFO
    assert chain[4].sub == "nothing flagged"
    assert chain[4].severity == OK


def test_chain_describes_the_worst_page_not_the_first():
    # With one clean link and one credential trap, describing the clean one
    # would hide the very thing the user needs to see.
    results = [page("good.example"), page("trap.example", "malicious", True)]
    chain = chain_after_detonation(email_chain(), results)
    assert chain[3].sub == "to trap.example"
    assert chain[4].sub == "credential trap"


def test_chain_says_when_no_page_loaded():
    # A link that errored was not checked; "nothing flagged" there would be
    # a false all-clear.
    chain = chain_after_detonation(email_chain(), [page("dead.example", error="net::ERR")])
    assert chain[3].sub == "not followed"
    assert chain[4].sub == "couldn't load"


def test_chain_keeps_a_suspected_phish_when_nothing_loaded():
    # Phish sites are often taken down within hours. If the page won't load,
    # the suspicion worked out from the link itself is still the best
    # evidence and must not be downgraded to a neutral "couldn't load".
    chain = email_chain()
    chain[4] = ChainNode("Landing Page", "suspected phish", BAD)
    updated = chain_after_detonation(chain, [page("gone.example", error="timeout")])
    assert updated[4].sub == "suspected phish"
    assert updated[4].severity == BAD


def test_chain_leaves_other_steps_alone():
    # Only the two link steps come from the sandbox; sender and auth results
    # came from the headers and must survive untouched.
    chain = chain_after_detonation(email_chain(), [page("a.example")])
    assert chain[0].sub == "spoofed"
    assert chain[1].sub == "pass"
    assert len(chain) == 5


def test_chain_shortens_a_long_landing_domain():
    # The caption sits under a small step marker; a long hostname would push
    # the whole chain row sideways on a phone.
    chain = chain_after_detonation(email_chain(), [page("a" * 40 + ".example", cross_domain=True)])
    assert len(chain[3].sub) == 22


def test_chain_rejects_bad_input():
    # A None here would otherwise surface as an AttributeError deep inside
    # the scan, far from the caller that passed it.
    raised = False
    try:
        chain_after_detonation(email_chain(), None)
    except ValueError:
        raised = True
    assert raised


def test_detect_bot_challenge_and_unverified_chain():
    assert "Cloudflare" in detect_bot_challenge("Just a moment...", "Checking your browser")
    assert detect_bot_challenge("Verify you are human", "") != ""
    assert detect_bot_challenge("Sign in - Example Bank", "Enter your email and password") == ""
    assert detect_bot_challenge("Order Status - Shop", "Please wait just a moment while we load your receipt.") == ""

    bot_page = page("blocked.example", level="unverified", cross_domain=True)
    bot_page["bot_blocked"] = True
    bot_page["bot_challenge_reason"] = "Cloudflare browser check"
    chain = chain_after_detonation(email_chain(), [bot_page])
    assert chain[4].sub == "bot-blocked"
    assert chain[4].severity == INFO

    # Preserve BAD link-heuristic judgment on the attack chain even behind Turnstile.
    bad_chain = email_chain()
    bad_chain[4] = ChainNode("Landing Page", "suspected phish", BAD)
    preserved = chain_after_detonation(bad_chain, [bot_page])
    assert preserved[4].sub == "suspected phish"
    assert preserved[4].severity == BAD

    finding = sandbox_finding(bot_page, "https://blocked.example/login")
    assert finding is not None
    assert finding.severity == INFO
    assert "blocked inspection" in finding.title.lower()


class _Devtools:
    """A page that answers every question about it but one."""
    answers = {"boxes": {"title": "Sign in", "asks": ["password"], "frames": 1, "cut": False, "html": None, "text": None},
               "words": {"text": "Verify your account to keep using our services", "urgent": "verify your account"},
               "source": {"html": "<p>Verify your account to keep using our services</p>"}}

    def __init__(self, missing, silent):
        self.missing, self.silent = missing, silent

    async def send(self, method, params=None):
        if method != "Runtime.evaluate":
            return {"frameTree": {"frame": {"id": "1"}}, "executionContextId": 1}
        question = next(q for q in self.answers if f'("{q}", ' in params["expression"])
        if question != self.missing:
            return {"result": {"value": self.answers[question]}}
        if self.silent:
            await asyncio.Event().wait()
        return {"result": {"subtype": "error"}}    # what a script that failed sends


@pytest.mark.parametrize("silent", [False, True])
@pytest.mark.parametrize("missing", ["boxes", "words", "source", "nothing"])
def test_one_answer_that_never_comes_does_not_cost_the_others(missing, silent):
    async def session(page):
        return _Devtools(missing, silent)

    page, out = SimpleNamespace(context=SimpleNamespace(new_cdp_session=session), frames=[None]), {}

    async def read():
        try:
            await asyncio.wait_for(_observe_page(page, (), out), 0.3)
        except asyncio.TimeoutError:
            assert silent or missing == "boxes"    # asked again for a few seconds

    asyncio.run(read())
    assert out["credential_fields"] == ([] if missing == "boxes" else ["password"])
    assert out["urgent_text"] == ("" if missing == "words" else "verify your account")
    assert out["text_length"] == (None if missing == "words" else 46)
    # Without all of them, "no password box" or "no steps hidden in it" would be a guess.
    assert out["unread"] == (missing != "nothing")


def _observe_answers(monkeypatch, *tries):
    """Read a page that gives these answers, one list of them for each time it is asked."""
    left = list(tries)

    async def ask(page, note):
        for answer in left.pop(0) if left else []:
            if isinstance(answer, Exception):
                raise answer
            note(answer)

    monkeypatch.setattr(sandbox, "_ask", ask)
    monkeypatch.setattr(sandbox, "_EMPTY_S", 0.8)
    return asyncio.run(_observe_page(SimpleNamespace(frames=[None])))


_EMPTY = {"title": "", "asks": [], "frames": 0, "cut": False, "html": None, "text": None, "urgent": ""}
_SOURCE = {"html": "<p>Welcome to our library, open every day from nine to five.</p>"}
_LONG = {"text": "Welcome to our library, open every day from nine to five.", "urgent": ""}


def test_an_answer_from_an_earlier_try_does_not_count_for_the_next_page(monkeypatch):
    moved = RuntimeError("on its way to another page")
    # Nothing on it yet, and then it left. What came after it was never read.
    assert _observe_answers(monkeypatch, [_EMPTY, _SOURCE, {"text": ""}], [moved], [moved])["unread"]
    assert _observe_answers(monkeypatch, [_EMPTY, _SOURCE, {"text": ""}], [_EMPTY])["unread"]
    assert _observe_answers(monkeypatch, [_EMPTY, _SOURCE, {"text": ""}], [_EMPTY, _LONG])["unread"]
    # Its words came, but not what it asks for: that takes another try.
    out = _observe_answers(monkeypatch, [_SOURCE, _LONG], [{**_EMPTY, "asks": ["password"]}, _SOURCE, _LONG])
    assert out["has_password_field"] and not out["unread"]
    out = _observe_answers(monkeypatch, [_EMPTY, _SOURCE, {"text": ""}], [_EMPTY, _SOURCE, _LONG])
    assert not out["unread"] and out["text_length"] > 40


def test_a_page_too_big_to_look_through_is_not_called_seen(monkeypatch):
    assert not _observe_answers(monkeypatch, [_EMPTY, _SOURCE, _LONG])["unread"]
    assert _observe_answers(monkeypatch, [{**_EMPTY, "cut": True}, _SOURCE, _LONG])["unread"]
    assert _observe_answers(monkeypatch, [_EMPTY, {**_SOURCE, "cut": True}, _LONG])["unread"]
    # Nor is one that we ran out of time for while looking for steps.
    monkeypatch.setattr(sandbox, "_STEPS_S", 0.05)
    monkeypatch.setattr(clickfix, "assess_page", lambda *a: time.sleep(0.3) or clickfix.NONE)
    assert _observe_answers(monkeypatch, [_EMPTY, _SOURCE, _LONG])["unread"]


def test_a_challenge_is_known_as_soon_as_its_title_is(monkeypatch):
    out: dict = {}

    async def ask(page, note):
        note({**_EMPTY, "title": "Just a moment..."})
        await asyncio.Event().wait()

    async def read():
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(_observe_page(SimpleNamespace(frames=[None]), (), out), 0.3)

    monkeypatch.setattr(sandbox, "_ask", ask)
    asyncio.run(read())
    assert out["bot_blocked"] and out["bot_challenge_reason"] == "Cloudflare browser check"

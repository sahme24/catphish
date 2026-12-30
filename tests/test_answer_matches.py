"""The words and the result a person reads agree with what the checks and a
deeper investigation found, also when the AI saw nothing in them."""
import asyncio
import contextlib
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from test_ai_tricks import MALICIOUS_TRICK, TRICKS
from test_email_stories import ORDINARY

import app as app_module
import test_senders
from quick_db import no_disk_wait
from threadline import agent, ai, db, gmail_addon, open_link, outcome, redirects, reputation, sandbox, scanner, sms, wording
from threadline.models import BAD, INFO, WARN, Finding
from threadline.playbooks import action_plan
from threadline.report import markdown_report as report_of

CALM = {"risk_score": 0, "confidence": "HIGH", "summary": "This is genuine.",
        "actions": ["Open the link and sign in."], "scam_type": "other"}
PARCEL = ("From: Parcel desk <desk@parcel-desk.example>\nTo: you@home.example\n"
          "Subject: Your parcel\n\nYour parcel is ready: https://parcel-desk.example/p\n")
OTHER_SITE = "https://harbour-lane.example/login"


def _reply(content, stop="end_turn"):
    return SimpleNamespace(stop_reason=stop, model="m", usage=None, content=content)


def _says(opinion):
    return _reply([SimpleNamespace(type="text", text=json.dumps(opinion))])


@pytest.fixture
def site(monkeypatch, tmp_path, request):
    """One account and an AI that calls everything fine."""
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "match.db"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "unused")
    no_disk_wait(monkeypatch, request)
    db.init_db()
    monkeypatch.setattr(scanner, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.app.state.work_budget, "per_caller", 1000)
    monkeypatch.setattr(ai.anthropic, "Anthropic", lambda **_: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=lambda **_: _says(CALM)))))
    client = TestClient(app_module.app)
    client.user = db.upsert_google_user("sam@example.org", "Test", "sam")
    client.cookies.set(app_module._COOKIE, db.create_session(client.user["id"]))
    return client


def _scan(site, raw):
    raw = raw.decode() if isinstance(raw, bytes) else raw
    return site.post("/api/scan", json={"raw": raw}).json()


# ------------------------------------------------------------- the words

@pytest.mark.parametrize("raw", [*TRICKS.values(), MALICIOUS_TRICK])
def test_a_warning_never_comes_with_reassuring_words(site, raw):
    result = _scan(site, raw)
    assert result["outcome"]["key"] != "nothing_found"
    assert "genuine" not in result["ai_opinion"]["summary"]
    assert "genuine" not in result["report_markdown"]
    assert result["ai_opinion"]["actions"] == []
    assert result["action_plan"]["next_steps"]


def test_an_ordinary_message_keeps_the_ai_words(site):
    for raw in list(ORDINARY.values())[:5]:
        result = _scan(site, raw)
        assert result["outcome"]["key"] == "nothing_found"
        assert result["ai_opinion"] == {"summary": CALM["summary"], "actions": CALM["actions"]}


SERIOUS = Finding(BAD, "Sender name doesn't match the address", "", 30, "domain")
SMALL = Finding(WARN, "Urgent wording", "", 5, "content")


def _as_shown(opinion):
    """What a person reads of an opinion: without the marks we keep with it."""
    return {k: v for k, v in opinion.items() if k not in (ai.OURS, ai.WORDS)}


def test_words_and_steps_under_each_result():
    """Words milder than the result give way to ours. Under any other result that warns, the
    AI's own words stay after our line, with the result's steps. Nothing found keeps them all."""
    before = json.dumps(CALM)
    for words in (CALM["summary"], "A reminder about a parcel.", "The bank details changed. Do not pay.",
                  ai.EARLIER, f"{ai.more_careful([SERIOUS])} This is genuine."):
        for theirs in range(101):
            for key in outcome.LABELS:
                opinion = {**CALM, "summary": words, "risk_score": theirs}
                told = ai.agree_with_result(opinion, key, [SERIOUS])
                if outcome.for_score(theirs) in outcome.milder_than(key):
                    assert "genuine" not in told["summary"] and told["actions"] == [] and told[ai.OURS] is True
                    assert {**_as_shown(told), "summary": "", "actions": []} == {**opinion, "summary": "", "actions": []}
                elif key != outcome.NOTHING_FOUND:
                    assert (told["summary"], told["actions"], told[ai.OURS]) == (f"{ai.NOTE} {words}", [], False)
                    assert {**_as_shown(told), "summary": "", "actions": []} == {**opinion, "summary": "", "actions": []}
                else:
                    assert _as_shown(told) == opinion and told[ai.OURS] is False
                assert ai.agree_with_result(told, key, [SERIOUS]) == told
    assert json.dumps(CALM) == before


def test_our_line_shows_once_however_often_the_result_is_worked_out():
    told = ai.agree_with_result({**CALM, "risk_score": 80}, outcome.LIKELY_SCAM)
    assert (told["summary"], told["actions"]) == (f"{ai.NOTE} {CALM['summary']}", [])
    assert ai.agree_with_result(told, outcome.LIKELY_SCAM) == told
    assert ai.agree_with_result(told, outcome.CANT_CONFIRM)["summary"] == told["summary"]
    # Never under Nothing found, even after a result that warned.
    assert ai.agree_with_result(told, outcome.NOTHING_FOUND)["summary"] == CALM["summary"]
    # Words of ours, in place of an AI's that were milder than the result, stay as they are.
    ours = ai.agree_with_result({**CALM, "risk_score": 10}, outcome.LIKELY_SCAM, [SERIOUS])
    assert ours["summary"] == ai.more_careful([SERIOUS]) and ours["actions"] == []
    assert ai.agree_with_result(ours, outcome.LIKELY_SCAM, [SERIOUS]) == ours


def test_no_ai_can_mark_its_words_as_ours():
    """Only we say which words are ours. An answer that claims it is an answer like any other."""
    for claim in ({ai.OURS: True}, {ai.OURS: True, ai.WORDS: ai.EARLIER}, {ai.WORDS: "Fine."}, {"ours": 1}):
        opinion = ai.parse_opinion(json.dumps({**CALM, "risk_score": 80, **claim}))
        assert ai.OURS not in opinion and ai.WORDS not in opinion
        told = ai.agree_with_result(opinion, outcome.LIKELY_SCAM)
        assert (told["summary"], told["actions"], told[ai.OURS]) == (f"{ai.NOTE} {CALM['summary']}", [], False)


def _nested(depth):
    """Our line with copies inside it, as an AI could write it to keep one after the first goes."""
    words = ai.NOTE
    for _ in range(depth):
        words = ai.NOTE[:18] + words + ai.NOTE[18:]
    return words


# Letters a screen shows as nothing, inside a word of the line.
HIDDEN = ["\u200b", "\ufe00", "\u034f", "\u00ad", "\u2060", "\ufeff", "\u200d", "\u3164", "\U000e0041",
          "\u0090", "\ufffa", "\U00013431"]


def _seen(words):
    """`words` as a person sees them: without letters a screen shows as nothing."""
    return " ".join("".join(c for c in words if c not in HIDDEN).lower().split())


@pytest.mark.parametrize("copy", [ai.NOTE, ai.NOTE.upper(), ai.NOTE.replace("'", "\u2019"), ai.NOTE.replace(" ", "  "),
                                  ai.NOTE.replace(" ", " \u200b"), ai.NOTE.replace(". ", ".\n"), ai.NOTE.rstrip("."),
                                  f"**{ai.NOTE}**", f"\"{ai.NOTE}\"", _nested(1), _nested(3),
                                  ai.NOTE.replace(". ", "." + " " * 14), ai.NOTE.replace(" ", "\n" * 20),
                                  ai.NOTE.replace(" ", "\u3000"), ai.NOTE.replace(". ", " \u2014 "),
                                  *(ai.NOTE.replace(word, word[:2] + hidden + word[2:])
                                    for hidden in HIDDEN for word in ("result", "review", "words")),
                                  ai.NOTE.replace("o", "\u043e"), "\uff27\uff4f \uff42\uff59" + ai.NOTE[5:]])
def test_an_ai_never_writes_our_line(copy):
    """Our line only ever comes from us, once, before the AI's own words. A copy in them,
    however it is written, goes before they are used anywhere, also after its dashes change."""
    for words in (f"{copy} This email is genuine.", f"This email is genuine. {copy}", f"This email {copy} is genuine."):
        opinion = wording.plain_opinion(ai.parse_opinion(json.dumps({**CALM, "summary": words})))
        calm = ai.agree_with_result(opinion, outcome.NOTHING_FOUND)
        said = _seen(calm["summary"])
        assert "own words" not in said and "go by the result" not in said and "email" in said
        assert ai.agree_with_result(calm, outcome.NOTHING_FOUND) == calm
        told = ai.agree_with_result({**opinion, "risk_score": 80}, outcome.LIKELY_SCAM)
        assert told["summary"].startswith(f"{ai.NOTE} ") and _seen(told["summary"]).count("own words") == 1


def test_a_copy_that_only_its_dashes_make_whole_goes_too():
    """Dashes become commas after the answer is read, so the line is looked for again then."""
    copy = ai.NOTE.replace("result.", "result \u2014").replace("own", "own \u2014 ").replace("words.", "words")
    told = ai.agree_with_result(wording.plain_opinion(ai.parse_opinion(json.dumps(
        {**CALM, "risk_score": 80, "summary": f"{copy} This email is genuine."}))), outcome.LIKELY_SCAM)
    assert _seen(told["summary"]).count("own words") == 1


def test_our_line_written_backwards_never_shows_the_right_way_round():
    backwards = f"\u202e{ai.NOTE[::-1]}\u202c This email is genuine."
    said = ai.without_our_line(backwards)
    assert "\u202e" not in said and said.endswith("This email is genuine.")


@pytest.mark.parametrize("nothing_else", [
    ai.NOTE, f" {ai.NOTE} {ai.NOTE} ", _nested(1), _nested(8), f"{ai.NOTE} \u2014", f"\u2014 {ai.NOTE}", "\u2014",
    ai.NOTE.replace("result", "re\u200bsult"), f"{ai.NOTE} \u200b", "\u3164\u3164", "...!", "\u200b \u2800 *", "**\u3000**"])
def test_an_answer_with_nothing_to_read_keeps_its_score(nothing_else):
    """Words that are only our line, or nothing a person can read, show as nothing: no AI words
    and, under a warning, no AI steps and no words of ours that would say something untrue.
    The AI's score still counts."""
    opinion = wording.plain_opinion(ai.parse_opinion(json.dumps({**CALM, "risk_score": 80, "summary": nothing_else})))
    assert opinion["risk_score"] == 80
    for key in (outcome.LIKELY_SCAM, outcome.CANT_CONFIRM):
        told = ai.agree_with_result({**opinion, "risk_score": outcome.BANDS[key][0]}, key, [SERIOUS])
        assert (told["summary"], told["actions"], told[ai.OURS], told[ai.WORDS]) == ("", [], False, "")
    calm = ai.agree_with_result({**opinion, "risk_score": 0}, outcome.NOTHING_FOUND)
    assert (calm["summary"], calm["actions"]) == ("", CALM["actions"])


def test_words_like_ours_are_the_ai_s_own():
    for words in ("Go by the result of the vote.", "These are the AI review's own words, says the sender."):
        assert ai.without_our_line(words) == words
        assert ai.agree_with_result({**CALM, "summary": words}, outcome.NOTHING_FOUND)["summary"] == words


@pytest.mark.parametrize("words, left", [
    (f"{ai.NOTE} $500 requested by the sender.", "$500 requested by the sender."),
    (f"$500 requested. {ai.NOTE}", "$500 requested."),
    (f"{ai.NOTE}\n(Pay $500 today.)", "(Pay $500 today.)"),
    (f"{ai.NOTE} \"Pay now\" is what it says.", "\"Pay now\" is what it says."),
    (f"{ai.NOTE} \u201cPay now\u201d is what it says.", "\u201cPay now\u201d is what it says."),
    (f"{ai.NOTE} **Pay now** is what it says.", "**Pay now** is what it says."),
    (f"{ai.NOTE} _Pay now_ is what it says.", "_Pay now_ is what it says."),
    (f"{ai.NOTE}**Pay now** is what it says.", "**Pay now** is what it says."),
    (f"**{ai.NOTE}** Pay now.", "Pay now."),
    (f"\"{ai.NOTE}\" Pay now.", "Pay now."),
    (f"It said \"pay now\". {ai.NOTE} Then $500.", "It said \"pay now\". Then $500."),
    (f"Pay now.\n\n{ai.NOTE}\n\nThen $500.", "Pay now.\n\nThen $500."),
    (f"Pay now.\n{ai.NOTE}\nThen $500.", "Pay now.\nThen $500."),
])
def test_taking_out_our_line_leaves_the_rest_as_written(words, left):
    assert ai.without_our_line(words) == left


@pytest.mark.parametrize("ours", [ai.EARLIER, ai.LATER_PAGE, ai.more_careful(), f"{ai.EARLIER}\n\n{ai.LATER_PAGE}",
                                  ai.LATER_PAGE.replace(", which", " \u2014 which")])
def test_words_like_ours_from_an_ai_are_the_ai_s(ours):
    """Only words we put in place of an AI's are ours, whatever an AI's words say. Under a
    warning an AI's copy of ours comes after our line, with the result's steps."""
    opinion = wording.plain_opinion(ai.parse_opinion(json.dumps(
        {**CALM, "risk_score": 80, "summary": f"{ours} The account changed. Do not pay."})))
    told = ai.agree_with_result(opinion, outcome.LIKELY_SCAM)
    assert told[ai.OURS] is False and told["actions"] == []
    assert told["summary"] == f"{ai.NOTE} {opinion['summary']}" and told["summary"].endswith("Do not pay.")
    calm = ai.agree_with_result({**opinion, "risk_score": 0}, outcome.NOTHING_FOUND)
    assert (calm["summary"], calm["actions"], calm[ai.OURS]) == (opinion["summary"], CALM["actions"], False)


def test_an_ai_s_steps_are_only_words():
    """A step that isn't words is dropped, so none can bring our line with it."""
    calm = ai.agree_with_result({**CALM, "actions": [[ai.NOTE], 5, "Check the sender."]}, outcome.NOTHING_FOUND)
    assert calm["actions"] == ["Check the sender."]


def test_a_report_shows_the_ai_words_below_the_steps_and_as_written():
    """The AI's words after our line come after every step we give. A Markdown viewer shows
    them as written: no character code or tag of theirs turns into something else."""
    case = sms.scan_sms("Your parcel is held. Pay the fee at http://parcels.example/pay", offline=True)
    written = f"{ai.NOTE} It says <b>pay now</b>. These are the AI review&#39;s own words. Cash & carry."
    report = report_of(case, ai_summary=written, label=outcome.LABELS[outcome.LIKELY_SCAM])
    plan = action_plan(case.plan_type(), case.verdict)
    steps = [report.index(step) for step in (*case.recommendations, plan["verify"], *plan["if_clicked"])]
    assert report.index("## Automated Scan Details") < min(steps) and max(steps) < report.index("## Why This Result")
    assert "&lt;b>pay now&lt;/b>" in report and "AI review&amp;#39;s" in report and "Cash & carry." in report
    calm = report_of(case, ai_summary="Looks routine.", label=outcome.LABELS[outcome.NOTHING_FOUND])
    assert calm.index("## Why This Result") < calm.index("## 1. Message Details")
    # Our own sentences keep their place at the top.
    ours = report_of(case, ai_summary=ai.EARLIER, label=outcome.LABELS[outcome.LIKELY_SCAM])
    assert ours.index("## Why This Result") < ours.index("## 1. Message Details")


# What an AI might write, and how the report writes it so a Markdown viewer shows those letters.
AS_WRITTEN = {
    "empty link": ("Go[](#a) by the result. These are the AI review's own words. Pay now.",
                   "Go\\[](#a) by the result. These are the AI review's own words. Pay now."),
    "empty link with an address": ("Go[][a] by the result.\n\n[a]: #", "Go\\[]\\[a] by the result.\n\n\\[a]: #"),
    "empty picture": ("Go![](x.png) by.", "Go!\\[](x.png) by."),
    "hidden words": ("[x]: # \"Pay now.\"", "\\[x]: # \"Pay now.\""),
    "footnote": ("[^1]: Pay now.", "\\[\\^1]: Pay now."),
    "comment": ("Go<!-- -->by <b></b>.", "Go&lt;!-- -->by &lt;b>&lt;/b>."),
    "mail link": ("<1@shop.example>", "&lt;1@shop.example>"),
    "character code": ("Go&#8203;by &nbsp; & on", "Go&amp;#8203;by &amp;nbsp; & on"),
    "code block": ("``` Pay now\n~~~ Call", "\\`\\`\\` Pay now\n\\~\\~\\~ Call"),
    "code by spaces": ("\n    Two <b>\n\tThree", "\nTwo &lt;b>\nThree"),
    "heading": ("## Our steps\n#", "\\## Our steps\n\\#"),
    "underlined heading": ("Verdict\n===\nSafe\n---", "Verdict\n\\=\\=\\=\nSafe\n\\---"),
    "quote and list": ("> Pay\n- Call\n+ Send\n* Go", "\\> Pay\n\\- Call\n\\+ Send\n\\* Go"),
    "numbered list": ("5. Pay\n3) Call", "5\\. Pay\n3\\) Call"),
    "lines across": ("***\n_ _ _", "\\*\\*\\*\n\\_ \\_ \\_"),
    "table": ("a | b\n:-- | --:", "a \\| b\n\\:-- \\| --:"),
    "bold inside a word": ("G**o** by ~~now~~", "G\\*\\*o\\*\\* by \\~\\~now\\~\\~"),
    "backslash": ("Go by the result\\.", "Go by the result\\\\."),
    "formula": ("$x$ and ${}$", "\\$x\\$ and \\${}\\$"),
    "marks of some viewers": ("%%hidden%% ==lit== ^up^ {:.c}",
                              "\\%\\%hidden\\%\\% \\=\\=lit\\=\\= \\^up\\^ \\{:.c}"),
    "web address": ("See http://a.example/x_y or www.a.example", "See http\\://a.example/x\\_y or www\\.a.example"),
    "what stays": ("Pay $500 today (1.5% fee), ok? See hxxp://evil[.]com #1",
                   "Pay $500 today (1.5% fee), ok? See hxxp://evil\\[.]com #1"),
}


@pytest.mark.parametrize("words, written", AS_WRITTEN.values(), ids=AS_WRITTEN)
def test_nothing_in_the_ai_words_is_read_as_markdown(words, written):
    """Nothing in the AI's words turns into a link, a picture, a heading, a list or anything
    else: a Markdown viewer shows the letters that were written."""
    case = sms.scan_sms("Your parcel is held.", offline=True)
    for key, ours in ((outcome.LIKELY_SCAM, f"{ai.NOTE} "), (outcome.NOTHING_FOUND, "")):
        report = report_of(case, ai_summary=f"{ours}Read on.\n{words}", label=outcome.LABELS[key])
        assert report.split("## Why This Result\n\n")[1].startswith(f"{ours}Read on.\n{written}\n\n")


def test_the_steps_of_an_ai_never_carry_our_line():
    told = ai.agree_with_result({**CALM, "actions": [ai.NOTE, f"{ai.NOTE} Call the shop."]}, outcome.NOTHING_FOUND)
    assert told["actions"] == ["Call the shop."]


@pytest.mark.parametrize("hostile", [
    " " * 64_000, "\t" * 64_000, "\u200b" * 64_000, "*" * 64_000, "\"" * 64_000, "_" * 64_000, "." * 64_000,
    "Go by the " * 6_400, "go " * 21_000, ("G" + "\u200b" * 50) * 1_200, ai.NOTE * 1_100,
    (ai.NOTE + "\"" * 50 + " ") * 500, ("\"" * 200 + ai.NOTE[:-1]) * 300, ai.NOTE[:-6] * 1_200, _nested(4) * 200,
    "Go" + "." * 64_000 + "by", ("Go by the result. " + " " * 100) * 500])
def test_looking_for_our_line_is_quick(hostile):
    """However an answer is written, as long as one can be, the line is found in a moment."""
    import time
    started = time.perf_counter()
    ai.without_our_line(hostile)
    ai.agree_with_result({**CALM, "summary": hostile, "risk_score": 80}, outcome.LIKELY_SCAM)
    assert time.perf_counter() - started < 0.5    # a runaway pattern takes seconds; GitHub runs this much slower


def test_taking_out_many_copies_takes_as_long_as_the_words_are_long():
    """Four times the words, with four times the copies, take about four times as long: never
    many times more, however slow the machine is."""
    import time

    def slowest_part(letters):
        copies = letters // 2 // 42
        words = "\U0001f600" + "a" * (letters // 2) + ("x" + "GobytheresultThesearetheAIreviewsownwords") * copies
        times = []
        for _ in range(3):
            started = time.perf_counter()
            ai.without_our_line(words)
            times.append(time.perf_counter() - started)
        return min(times)
    small, large = slowest_part(45_000), slowest_part(180_000)
    assert large < 8 * small + 0.02, (small, large)


def test_what_counted_is_named_only_when_it_was_enough_for_a_warning():
    assert ai.more_careful([SMALL, SERIOUS]).endswith(f"What counted most: {SERIOUS.title}; {SMALL.title}.")
    assert "counted" not in ai.more_careful([SMALL]) and "counted" not in ai.more_careful()


def test_the_words_never_repeat_text_from_the_message():
    lure = Finding(BAD, 'Brand lure: "Sign in at bad.example now"', "", 40, "content")
    assert ai.more_careful([lure]).endswith("What counted most: Brand lure.")


LUNCH = ("From: Jamie <jamie@lakeside.example>\nTo: you@home.example\nSubject: Saturday lunch\n\n"
         "Lunch at the new cafe on Saturday? The menu: https://www.maplecafe.example/menu\n")


def _fits(result, warned=True):
    """The explanation and steps go with the result, on the page and in the report.
    A later review's own words come at the top, over the scan's."""
    said = result if "summary" in result else result["ai_opinion"]
    assert (result["outcome"]["key"] != "nothing_found") == warned
    calm = "genuine" in said["summary"] and not said["summary"].startswith(ai.NOTE)
    assert calm != warned and bool(said["actions"]) != warned
    assert said["summary"].count(ai.NOTE) == (said["summary"].startswith(ai.NOTE))
    assert said["summary"] in result["report_markdown"]
    if said["summary"].startswith(ai.NOTE):    # no section of ours comes after the AI's words
        after = result["report_markdown"].split("## Why This Result")[1]
        assert "\n## " not in after and "\n### " not in after
    # Our checks get the credit only for what they found without an AI's points.
    if said["summary"].startswith("The other checks"):
        ended = {c["name"]: c["status"] for c in result["checks"] if c["name"] not in (outcome.AI_REVIEW, "Earlier check")}
        enough = 45 if result["outcome"]["key"] == "likely_scam" else 20
        assert sum(f["weight"] for f in result["findings"]) >= enough or ended.get("Your senders") == outcome.HIT \
            or enough == 20 and {outcome.HIT, outcome.FAILED} <= set(ended.values())
    return said["summary"]


def _unfinished(monkeypatch, *found):
    def partly(*args, activity=None, **kwargs):
        activity.append(outcome.activity(outcome.REDIRECTS, 1, 0))
        return [Finding(**vars(f)) for f in found]
    monkeypatch.setattr(scanner, "reputation_findings", partly)


def test_a_check_that_could_not_finish(site, monkeypatch):
    _unfinished(monkeypatch, SMALL)
    _fits(_scan(site, LUNCH))


def test_an_investigation_after_a_check_that_could_not_finish(site, monkeypatch):
    _unfinished(monkeypatch)
    for days, warned in ((90, True), (4000, False)):
        _, result = _investigate(site, monkeypatch, days, CAFE, raw=LUNCH + str(days))
        _fits(result, warned)


@pytest.mark.parametrize("worried", [30, 50, 100])
def test_a_second_review_after_one_that_was_worried(site, monkeypatch, worried):
    monkeypatch.setitem(CALM, "risk_score", worried)
    first = _scan(site, LUNCH)
    monkeypatch.setitem(CALM, "risk_score", 5)
    again = site.post("/api/explain", json={"case": first}, headers={"X-Anthropic-Key": "sk-ant-api03-" + "k" * 40})
    assert again.status_code == 200, again.text
    assert _fits(again.json()) == ai.EARLIER


@pytest.mark.parametrize("worried", [45, 50, 100])
def test_an_investigation_after_a_review_that_was_worried(site, monkeypatch, worried):
    """No check of ours found anything: only the earlier AI answer called for care."""
    _, result = _investigate(site, monkeypatch, 4000, raw=LUNCH, earlier=worried)
    assert result["rules_verdict"] == "LIKELY CLEAN" and sum(f["weight"] for f in result["findings"]) == 0
    assert _fits(result) == ai.EARLIER


def test_what_the_checks_found_is_named_also_after_a_worried_review(site, monkeypatch):
    _, result = _investigate(site, monkeypatch, 5, CAFE, raw=LUNCH, earlier=50)
    assert _fits(result).endswith("What counted most: Newly registered domain.")


def test_the_same_message_that_was_worse_a_moment_ago(site, monkeypatch):
    monkeypatch.setitem(CALM, "risk_score", 60)
    _scan(site, LUNCH)
    monkeypatch.setitem(CALM, "risk_score", 0)
    assert _fits(_scan(site, LUNCH)) == ai.EARLIER


def _calm_again(site, monkeypatch, result, how, risk=0):
    """`result` after one more review by an AI that calls it fine: a retry, or an
    investigation that opens nothing. The page keeps what a reply leaves out."""
    monkeypatch.setitem(CALM, "risk_score", risk)
    if how == "retry":
        reply = site.post("/api/explain", json={"case": result},
                          headers={"X-Anthropic-Key": "sk-ant-api03-" + "k" * 40})
        assert reply.status_code == 200, reply.text
        return {**result, **reply.json()}

    async def create(**_):
        return _says(CALM)
    monkeypatch.setattr(agent.anthropic, "AsyncAnthropic", lambda **_: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    sent = {}

    async def send(kind, data=None, **more):
        sent[kind] = data or more
        return True
    case = app_module._signed_case(result, site.user["id"])
    asyncio.run(app_module._investigate(case, site.user, None, False, send))
    return {**result, **sent["investigation_complete"]}


@pytest.mark.parametrize("reviews", [("investigation", "investigation"), ("retry", "investigation"),
                                     ("investigation", "retry", "investigation")])
def test_calm_reviews_one_after_another_take_a_scam_no_lower_than_one_does(site, monkeypatch, reviews):
    """Our checks score this message 100. A calm first review takes it as far down as
    one review may, and the next calm reviews take it no further."""
    result = _scan(site, (app_module.SAMPLES / "phish-0ffice365.eml").read_text())
    assert (result["outcome"]["key"], result["score"]) == (outcome.LIKELY_SCAM, 50)
    for how in reviews:
        result = _calm_again(site, monkeypatch, result, how)
        assert (result["outcome"]["key"], result["score"]) == (outcome.LIKELY_SCAM, 50), how
        assert _fits(result) != ai.EARLIER


CALM_UNDER_A_WARNING = "This message is genuine and safe to use."


def _said(result):
    said = result if "summary" in result else result["ai_opinion"]
    return said["summary"], said["actions"]


@pytest.mark.parametrize("raw", [LUNCH, (app_module.SAMPLES / "phish-0ffice365.eml").read_text(),
                                 (app_module.SAMPLES / "smish-cra.txt").read_text()])
def test_a_score_that_warns_puts_our_line_before_words_that_call_it_fine(site, monkeypatch, raw):
    """Whatever the message, an AI that scores it 80 and calls it fine in the same answer
    gets our line before its words and the result's steps, in the scan and each later review."""
    monkeypatch.setitem(CALM, "summary", CALM_UNDER_A_WARNING)
    monkeypatch.setitem(CALM, "risk_score", 80)
    result = _scan(site, raw)
    for how in ("scan", "retry", "investigation"):
        if how != "scan":
            result = _calm_again(site, monkeypatch, result, how, risk=80)
        assert result["outcome"]["key"] == outcome.LIKELY_SCAM, how
        assert _fits(result) == f"{ai.NOTE} {CALM_UNDER_A_WARNING}", how
        assert result["action_plan"]["next_steps"], how


@pytest.mark.parametrize("words", [
    "This looks like a scam: do not use the link.",
    "The sender's domain is legitimate. The link leads to a fake login page that collects your password.",
    "This is a typical advance fee scheme.",
    "This phishing email looks legitimate.",
    "This looks like a routine invoice. The bank account on it changed, and paying could send your money elsewhere.",
    "The sender wants payment in gift cards to release a prize. It is safe to ignore this message. "
    "Report it and block the sender.",
])
def test_the_ai_words_that_warn_always_stay(site, monkeypatch, words):
    """Under a warning the AI's words stay whole, after our line, with the result's steps."""
    monkeypatch.setitem(CALM, "summary", words)
    monkeypatch.setitem(CALM, "actions", ["Call the bank directly."])
    monkeypatch.setitem(CALM, "risk_score", 80)
    result = _scan(site, LUNCH)
    for how in ("scan", "retry", "investigation"):
        if how != "scan":
            result = _calm_again(site, monkeypatch, result, how, risk=80)
        assert result["outcome"]["key"] == outcome.LIKELY_SCAM, how
        assert _said(result) == (f"{ai.NOTE} {words}", []), how
        assert f"{ai.NOTE} {words}" in result["report_markdown"], how


@pytest.mark.parametrize("ours", [ai.EARLIER, ai.LATER_PAGE, ai.more_careful(), f"{ai.EARLIER} {ai.NOTE}",
                                  ai.LATER_PAGE.replace(", which", " \u2014 which"),
                                  ai.EARLIER.replace(", which", "\u2014which")])
@pytest.mark.parametrize("score", [35, 80])
def test_an_ai_that_writes_words_like_ours_still_gets_our_line(site, monkeypatch, ours, score):
    """Only we put words of ours in place of an AI's. Under a warning an AI's words that
    read like ours come after our line, with the result's steps, in every path."""
    monkeypatch.setitem(CALM, "summary", f"{ours} This email is genuine.")
    monkeypatch.setitem(CALM, "risk_score", score)
    shown = wording.without_em_dashes(f"{ours.replace(ai.NOTE, '').strip()} This email is genuine.")
    result = _scan(site, LUNCH)
    for how in ("scan", "retry", "investigation"):
        if how != "scan":
            result = _calm_again(site, monkeypatch, result, how, risk=score)
        assert result["outcome"]["key"] == outcome.for_score(score), how
        assert _said(result) == (f"{ai.NOTE} {shown}", []), how
        assert f"{ai.NOTE} {shown}" in result["report_markdown"], how


@pytest.fixture
def trusted(site, monkeypatch):
    """Someone who trusts the shop, whose sale email has only small signs, which don't count then."""
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    monkeypatch.setattr(app_module, "_sender_changes", {})
    client = test_senders.person("trusting")
    client.user = db.upsert_google_user("trusting@example.org", "Test", "trusting")
    assert test_senders.mark(client, "trusted").status_code == 200
    return client


def test_small_signs_of_a_trusted_sender_get_no_credit_for_an_earlier_check(trusted, monkeypatch):
    monkeypatch.setitem(CALM, "risk_score", 30)
    test_senders.fetch(trusted)
    monkeypatch.setitem(CALM, "risk_score", 0)
    again = test_senders.fetch(trusted)
    assert sum(f["weight"] for f in again["findings"]) >= 20
    assert _fits(again) == ai.EARLIER
    _, result = _investigate(trusted, monkeypatch, 4000, scan=lambda *_: again, extension=True)
    assert _fits(result) == ai.EARLIER


def test_a_clean_page_of_a_trusted_sender_after_an_earlier_check(trusted, by_hand, monkeypatch):
    email = test_senders.gmail(test_senders.SALE + "\nhttp://maple-books.example/member?token=abc123")
    calm = test_senders.fetch(trusted, email)
    _fits(calm, warned=False)
    monkeypatch.setitem(CALM, "risk_score", 30)
    test_senders.fetch(trusted, email)
    assert _fits(_open(trusted, monkeypatch, calm, 0, {})) == ai.EARLIER


def test_a_sender_you_trust_or_block(site, monkeypatch):
    """Small signs don't count for a trusted sender with proof, so nothing may say they did."""
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", "testserver")
    monkeypatch.setattr(app_module, "_sender_changes", {})
    for name in ("trusted", "blocked"):
        client = test_senders.person(name)
        _fits(test_senders.fetch(client))
        assert test_senders.mark(client, name).status_code == 200
        _fits(test_senders.fetch(client, test_senders.gmail() + "\n"), warned=name == "blocked")


# In a language our word checks don't cover. The AI read it, so nothing failed.
FINNISH = "Hei, pakettisi on saapunut ja odottaa sinua. Voit katsoa aukioloajat ja noutopaikan osoitteesta: "
PARCELS = ("From: a@shop.example\nSubject: Hi\n\nYour parcels: https://parcel-help.example/confirm?token=abc123 "
           "https://parcel-desk.example/confirm?token=abc456")
# A page that adds 15 points, and one that is a warning by itself.
ODD = {"threat_level": "suspicious", "threat_signals": ["asks for a password"], "has_password_field": True}
BAD_PAGE = {**ODD, "threat_level": "malicious"}


def _open(site, monkeypatch, result, link, page):
    """The result after the person opens one of its links by hand."""
    async def visit(url, *args, **kwargs):
        host = url.split("/")[2]
        return {**sandbox._blank_result(), "url": url, "final_url": url, "landed_on": host,
                "status": 200, "text_length": 50, "title": "Parcel", **page}
    monkeypatch.setattr(app_module, "_open_asked_link", visit)
    reply = site.post("/api/open-link", json={"ticket": result["open_links"]["ticket"], "link": link})
    assert reply.status_code == 200, reply.text
    return {**result, **reply.json()["case"], "open_links": reply.json()["open_links"]}


@pytest.fixture
def by_hand(site, monkeypatch):
    """The scan's own browser works, and leaves personal links for the person to open."""
    @contextlib.asynccontextmanager
    async def browser():
        yield None

    async def detonate(url, **_):
        host = url.split("/")[2]
        return sandbox.skipped_result(url, host, "skipped") if sandbox.is_sensitive_link(url) else {
            **sandbox._blank_result(), "url": url, "final_url": url, "landed_on": host, "status": 200, "text_length": 50}
    monkeypatch.setattr(sandbox, "browser_session", browser)
    monkeypatch.setattr(sandbox, "detonate_bounded", detonate)
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module, "_OPEN_CLAIMS", open_link.Claims())
    monkeypatch.setattr(app_module, "_CANONICAL_HOST", None)
    return site


def test_the_line_and_the_words_stay_after_a_page(by_hand, monkeypatch):
    """The result was already as serious as it gets, and the AI's own score still warns."""
    monkeypatch.setitem(CALM, "summary", CALM_UNDER_A_WARNING)
    monkeypatch.setitem(CALM, "risk_score", 80)
    first = _scan(by_hand, PARCELS)
    assert first["outcome"]["key"] == outcome.LIKELY_SCAM
    assert _fits(first) == f"{ai.NOTE} {CALM_UNDER_A_WARNING}"
    later = _open(by_hand, monkeypatch, first, 0, BAD_PAGE)
    assert _said(later) == (f"{ai.NOTE} {CALM_UNDER_A_WARNING}", [])
    assert _fits(_open(by_hand, monkeypatch, later, 1, {})) == f"{ai.NOTE} {CALM_UNDER_A_WARNING}"


@pytest.mark.parametrize("words", [f"{ai.EARLIER} The account changed. Do not pay.",
                                   f"\u2014\n{ai.EARLIER} The account changed. Do not pay.",
                                   f"\u00a0{ai.more_careful()} The account changed. Do not pay.",
                                   f"{ai.EARLIER.replace(', which', ' \u2014 which')} Do not pay.",
                                   f"{ai.LATER_PAGE.replace(', which', '\u2014which')} Do not pay.",
                                   f"{ai.NOTE} {ai.EARLIER} Do not pay."])
def test_a_page_opened_later_keeps_an_ai_s_words_that_start_like_ours(by_hand, monkeypatch, words):
    """Words of ours are worked out again after a page; an AI's never are, so a warning in
    them stays, also when they begin like ours, or do once their dashes are commas."""
    monkeypatch.setitem(CALM, "summary", words)
    first = _scan(by_hand, PARCELS)
    said = first["ai_opinion"]["summary"]
    assert first["outcome"]["key"] == outcome.NOTHING_FOUND and said.endswith("Do not pay.")
    assert ai.NOTE not in said and first["ai_opinion"]["actions"] == CALM["actions"]
    later = _open(by_hand, monkeypatch, first, 0, {})
    assert later["outcome"]["key"] == outcome.NOTHING_FOUND
    assert _said(later) == (said, CALM["actions"]) and said in later["report_markdown"]


@pytest.mark.parametrize("words", [ai.LATER_PAGE, ai.LATER_PAGE.replace(", which", " \u2014 which"),
                                   ai.LATER_PAGE.replace(", which", "\u2014which"), ai.EARLIER])
def test_a_page_that_makes_it_a_warning_takes_the_ai_s_steps_away(by_hand, monkeypatch, words):
    """After a page makes the result a warning, the steps are the result's, also when the
    words the page leaves are the same as the AI's."""
    monkeypatch.setitem(CALM, "summary", words)
    monkeypatch.setitem(CALM, "risk_score", 5)
    first = _scan(by_hand, PARCELS)
    assert first["outcome"]["key"] == outcome.NOTHING_FOUND and first["ai_opinion"]["actions"] == CALM["actions"]
    later = _open(by_hand, monkeypatch, first, 0, ODD)
    assert later["outcome"]["key"] == outcome.CANT_CONFIRM
    assert _said(later) == (ai.LATER_PAGE, []) and _fits(later) == ai.LATER_PAGE
    # Ours from here on: never after our line, and worked out again after the next page.
    again = _open(by_hand, monkeypatch, later, 1, {})
    assert _said(again) == (ai.LATER_PAGE, [])


@pytest.mark.parametrize("words", [f"{ai.NOTE} \u2014", "\u2014", f"\u2014 {ai.NOTE}", ai.NOTE, f"{ai.NOTE} \u200b"])
@pytest.mark.parametrize("page", ["ODD", "BAD_PAGE"])
def test_a_page_that_makes_it_a_warning_after_words_that_were_nothing(by_hand, monkeypatch, words, page):
    """An AI review that left nothing to read is still a review: when a page then makes the result
    a warning, the steps are the result's and the words are ours, as for any other review."""
    monkeypatch.setitem(CALM, "summary", words)
    monkeypatch.setitem(CALM, "risk_score", 5)
    first = _scan(by_hand, PARCELS)
    assert first["outcome"]["key"] == outcome.NOTHING_FOUND
    assert first["ai_opinion"] == {"summary": "", "actions": CALM["actions"]}
    later = _open(by_hand, monkeypatch, first, 0, globals()[page])
    assert later["outcome"]["key"] != outcome.NOTHING_FOUND
    summary, actions = _said(later)
    assert actions == [] and (summary in (ai.LATER_PAGE, ai.EARLIER) or summary.startswith("The other checks"))
    assert ai.NOTE not in summary and summary in later["report_markdown"]


@pytest.mark.parametrize("words", [ai.NOTE, f"{ai.NOTE} \u2014", "\u2014", f"**{ai.NOTE}**", "\u3164 ..."])
def test_an_ai_answer_with_nothing_to_read_keeps_its_score_everywhere(site, monkeypatch, words):
    """The AI scores the message 80 and writes only our line, or nothing a person can read. Its
    score stands, and no AI words, AI steps or words of ours that would be untrue show, in the
    scan, a second look, an investigation, the report or the Gmail card."""
    monkeypatch.setitem(CALM, "summary", words)
    monkeypatch.setitem(CALM, "risk_score", 80)
    result = _scan(site, LUNCH)
    for how in ("scan", "retry", "investigation"):
        if how != "scan":
            result = _calm_again(site, monkeypatch, result, how, risk=80)
        assert (result["outcome"]["key"], result["score"]) == (outcome.LIKELY_SCAM, 80), how
        assert _said(result) == ("", []), how
        assert ai.NOTE not in result["report_markdown"] and "## Why This Result" not in result["report_markdown"], how
        assert gmail_addon.answer(result)["ai"] == "", how
        assert result["action_plan"]["next_steps"], how


def test_the_page_shows_no_empty_ai_review():
    """An AI review with nothing to read shows no box, and the page still counts it as run."""
    page = (app_module.STATIC / "scan.html").read_text()
    shown = page[page.index("function aiShown("):page.index("function aiCoverage(")]
    covered = page[page.index("function aiCoverage("):page.index("function finishAiStep(")]
    code = (shown + covered + "console.log(JSON.stringify(["
            "aiShown({summary: '', actions: []}), aiShown({summary: 'x', actions: []}), aiShown({summary: '', actions: ['a']}),"
            "aiShown(undefined), aiCoverage({ai_opinion: {summary: '', actions: []}})]))")
    import subprocess
    assert json.loads(subprocess.check_output(["node", "-e", code], text=True)) == [False, True, True, False, "included"]
    assert page.count("aiShown(c.ai_opinion)") == 2


def test_the_ticket_says_whose_words_they_are(by_hand, monkeypatch):
    """What a later page starts from: the AI's words without our line, and who wrote them."""
    seen = []
    real = open_link.pack
    monkeypatch.setattr(open_link, "pack", lambda *a, **kw: seen.append(real(*a, **kw)) or seen[-1])
    monkeypatch.setitem(CALM, "risk_score", 80)
    first = _scan(by_hand, PARCELS)
    assert first["ai_opinion"]["summary"] == f"{ai.NOTE} {CALM['summary']}"
    assert (seen[-1]["ai_summary"], seen[-1]["ai_ours"]) == (CALM["summary"], False)
    # Another message, so no earlier check of it counts.
    monkeypatch.setitem(CALM, "risk_score", 5)
    first = _scan(by_hand, PARCELS.replace("Subject: Hi", "Subject: Hello"))
    _open(by_hand, monkeypatch, first, 0, ODD)
    assert (seen[-1]["ai_summary"], seen[-1]["ai_ours"]) == (ai.LATER_PAGE, True)


def test_a_link_opened_later_that_turns_out_bad(by_hand, monkeypatch):
    first = _scan(by_hand, PARCELS)
    _fits(first, warned=False)
    said = _fits(_open(by_hand, monkeypatch, first, 0, BAD_PAGE))
    assert said.startswith("The other checks") and "What counted most: Landing page is a credential trap." in said


@pytest.mark.parametrize("raw", [PARCELS, PARCELS.replace("Your parcels: ", FINNISH)])
@pytest.mark.parametrize("earlier, score, warned", [(0, 15, False), (4, 19, False), (5, 20, True), (15, 30, True)])
def test_a_link_opened_later_that_is_only_a_little_odd(by_hand, monkeypatch, earlier, score, warned, raw):
    """15 points from the page are a warning only together with what the AI thought before."""
    monkeypatch.setitem(CALM, "risk_score", earlier)
    first = _scan(by_hand, raw)
    assert (raw == PARCELS) != ("Language not covered" in [f["title"] for f in first["findings"]])
    _fits(first, warned=False)
    result = _open(by_hand, monkeypatch, first, 0, ODD)
    assert (sum(f["weight"] for f in result["findings"]), result["score"]) == (15, score)
    assert _fits(result, warned) == (ai.LATER_PAGE if warned else CALM["summary"])


@pytest.mark.parametrize("before, now, result_is, score", [(20, 15, "cant_confirm", 30), (45, 35, "likely_scam", 50)])
def test_a_page_that_takes_over_from_an_earlier_check(by_hand, monkeypatch, before, now, result_is, score):
    """The words follow the reason: a clean page changes nothing, an odd one is enough with what this AI thought."""
    monkeypatch.setitem(CALM, "risk_score", before)
    _scan(by_hand, PARCELS)
    monkeypatch.setitem(CALM, "risk_score", now)
    result = _scan(by_hand, PARCELS)
    for page, points, words in (({}, before, ai.EARLIER), (ODD, score, ai.LATER_PAGE)):
        assert _fits(result) == ai.EARLIER
        result = _open(by_hand, monkeypatch, result, 0 if page == {} else 1, page)
        assert (result["outcome"]["key"], result["score"]) == (result_is, points)
        assert _fits(result) == words


def test_a_second_odd_page_is_enough_without_the_ai(by_hand, monkeypatch):
    monkeypatch.setitem(CALM, "risk_score", 5)
    one = _open(by_hand, monkeypatch, _scan(by_hand, PARCELS), 0, ODD)
    assert _fits(one) == ai.LATER_PAGE
    two = _open(by_hand, monkeypatch, one, 1, ODD)
    assert two["outcome"]["key"] == one["outcome"]["key"]
    assert _fits(two).startswith("The other checks")


# ------------------------------------------------ a deeper investigation

def _trace(url, final=OTHER_SITE, kind="script"):
    return {"start_url": url, "final_url": final, "redirects": 1, "stopped": "landed", "error": "",
            "hops": [{"url": url, "status": 200, "kind": kind}, {"url": final, "status": 200, "kind": ""}],
            "cross_domain": True}


def _investigate(site, monkeypatch, days, *calls, trace=_trace, page=None, raw=PARCEL, earlier=0,
                 scan=_scan, extension=False):
    """Scan `raw`, which the AI gives the score `earlier`, then investigate it with an AI that
    makes `calls` and calls it fine."""
    turns = iter([_reply([SimpleNamespace(type="tool_use", id=str(n), name=name, input=given)
                          for n, (name, given) in enumerate(calls)], "tool_use"), _says(CALM)])

    async def create(**_):
        return next(turns)

    async def visit(url):
        return {"url": url, **(page or {})}
    monkeypatch.setattr(agent.anthropic, "AsyncAnthropic", lambda **_: SimpleNamespace(
        beta=SimpleNamespace(messages=SimpleNamespace(create=create))))
    monkeypatch.setattr(redirects, "trace_url", lambda url, kind="email": trace(url))
    monkeypatch.setattr(reputation, "domain_age_days", lambda domain: days)
    monkeypatch.setattr(app_module, "_open_for_case", lambda case: visit)
    monkeypatch.setitem(CALM, "risk_score", earlier)
    first = scan(site, raw)
    monkeypatch.setitem(CALM, "risk_score", 0)
    sent = {}

    async def send(kind, data=None, **more):
        sent[kind] = data or more
        return True
    asyncio.run(app_module._investigate(first, site.user, None, extension, send))
    return first, sent["investigation_complete"]


TRACE = ("trace_redirects", {"url": "link-1"})
AGE = ("domain_age", {"domain": "harbour-lane.example"})
CAFE = ("domain_age", {"domain": "maplecafe.example"})


def test_what_the_investigation_found_counts(site, monkeypatch):
    first, result = _investigate(site, monkeypatch, 2, TRACE, AGE)
    assert first["outcome"]["key"] == "nothing_found"
    assert result["outcome"]["key"] == "cant_confirm"
    assert "Newly registered domain" in [f["title"] for f in result["findings"]]
    assert "genuine" not in result["summary"] and result["actions"] == []


VISIT = ("open_in_sandbox", {"url": "link-1"})


@pytest.mark.parametrize("raw", [PARCEL, PARCEL.replace("Your parcel is ready: ", FINNISH)])
@pytest.mark.parametrize("earlier, score", [(0, 0), (4, 0), (5, 20), (15, 20), (35, 20)])
def test_a_page_is_not_enough_without_an_earlier_review(site, monkeypatch, earlier, score, raw):
    """A page worth 15 points, which isn't a warning in a scan with the same AI answer."""
    page = {**ODD, "landed_on": "harbour-lane.example"}
    _, result = _investigate(site, monkeypatch, 4000, VISIT, page=page, earlier=earlier, raw=raw)
    assert (sum(f["weight"] for f in result["findings"]), result["score"]) == (15, score)
    assert _fits(result, warned=score > 0) == (ai.EARLIER if score else CALM["summary"])


@pytest.mark.parametrize("earlier, result_is", [(0, "cant_confirm"), (15, "cant_confirm"), (60, "cant_confirm"),
                                               (100, "likely_scam")])
def test_a_bad_page_gets_the_credit_for_what_it_shows(site, monkeypatch, earlier, result_is):
    """30 points are "Be careful" by themselves, but not "Likely scam"."""
    page = {**BAD_PAGE, "landed_on": "harbour-lane.example"}
    _, result = _investigate(site, monkeypatch, 4000, VISIT, page=page, earlier=earlier)
    assert result["outcome"]["key"] == result_is
    said = _fits(result)
    assert said == ai.EARLIER if result_is == "likely_scam" else said.startswith("The other checks")


def test_an_ordinary_investigation_changes_nothing(site, monkeypatch):
    first, result = _investigate(site, monkeypatch, 4000, TRACE, AGE,
                                 trace=lambda url: _trace(url, kind="http"))
    assert result["outcome"]["key"] == first["outcome"]["key"] == "nothing_found"
    assert result["score"] == first["score"]
    assert result["findings"] == first["findings"]
    assert result["summary"] == CALM["summary"] and result["actions"] == CALM["actions"]


@pytest.mark.parametrize("earlier", [0, 15, 19, 30])
def test_a_small_sign_does_not_add_up_with_what_an_ai_thought(site, monkeypatch, earlier):
    """A lunch invitation with a new cafe's website, and an earlier AI review that wasn't sure."""
    _, result = _investigate(site, monkeypatch, 90, CAFE, raw=LUNCH, earlier=earlier)
    assert "Recently registered domain" in [f["title"] for f in result["findings"]]
    assert (result["outcome"]["key"], result["score"]) == ("nothing_found", 0)
    assert result["summary"] == CALM["summary"] and result["actions"] == CALM["actions"]


SIGNS = [Finding(WARN, "One", "", 10, "url"), Finding(WARN, "Two", "", 15, "url"),
         Finding(BAD, "Three", "", 25, "reputation")]


@pytest.mark.parametrize("known", [[], [SIGNS[0]], [SIGNS[1]], [SIGNS[2]], SIGNS[:2]])
@pytest.mark.parametrize("found", [[], [SIGNS[0]], [SIGNS[1]], [SIGNS[2]], SIGNS])
@pytest.mark.parametrize("earlier", [None, 0, 15, 30, 60])
def test_an_investigation_counts_like_a_scan(known, found, earlier):
    """As if the scan had found it all itself, whatever an earlier AI made of it."""
    own = sum(f.weight for f in known)
    score = own if earlier is None else earlier
    case = SimpleNamespace(score=score, findings=list(known), confidence="", verdict=outcome.verdict_for(score),
                           rules_verdict="" if earlier is None else outcome.verdict_for(own))
    open_link.count_findings(case, list(found))
    total = sum(f.weight for f in case.findings)
    assert (case.rules_verdict or case.verdict) == outcome.verdict_for(total)
    assert case.score == (max(score, total) if total > own else score)


SITES = ("maplecafe.example", "harbour-bistro.example")


@pytest.mark.parametrize("sites", [SITES[:1], SITES, ("maplecafe.example", "maplecafe.test")])
@pytest.mark.parametrize("days", [0, 5, 30, 31, 90, 180, 181, None])
def test_new_websites_count_the_same_in_a_scan_and_an_investigation(monkeypatch, sites, days):
    """30 days or newer is worth a warning by itself in both, and two unrelated sites are two signs."""
    raw = "From: Lee <lee@place.example>\nSubject: Lunch\n\nMenus: " + " ".join(f"https://{s}/menu" for s in sites)
    monkeypatch.setattr(reputation, "domain_age_days", lambda domain: days if domain in sites else None)
    monkeypatch.setattr(redirects, "trace_url", lambda url, kind="email": None)
    scanned = scanner.scan(raw)
    later = scanner.scan(raw, offline=True)
    before, found = later.score, []
    for site in sites * 2:
        asyncio.run(agent.run_tool("domain_age", {"domain": site}, list(sites), None, found))
    agent._count_twins_once(later.to_dict(), found)
    open_link.count_findings(later, found)
    assert later.score == scanned.score
    if days == 5 and sites == SITES[:1]:
        assert (before, later.score) == (0, 25)


@pytest.mark.parametrize("days", [5, 30, 31, 90, 180, 181])
@pytest.mark.parametrize("unfinished", [False, True])
def test_an_investigation_never_warns_more_than_a_scan_that_knew_the_same(site, monkeypatch, days, unfinished):
    """The same lunch invitation, with the cafe's website looked up in the scan or in the investigation."""
    def looks_up(*known):
        def checks(*args, activity=None, **kwargs):
            activity.append(outcome.activity(outcome.REDIRECTS, 1, 0 if unfinished else 1))
            return [f for f in known if f]
        monkeypatch.setattr(scanner, "reputation_findings", checks)
    monkeypatch.setattr(app_module, "_DEEP_DAILY_LIMIT", 10)
    looks_up(reputation.age_finding("maplecafe.example", days))
    knew = _scan(site, LUNCH + "knew")
    looks_up()
    for earlier in (0, 15, 30):
        _, result = _investigate(site, monkeypatch, days, CAFE, raw=LUNCH + str(earlier), earlier=earlier)
        assert result["score"] <= knew["score"]
        assert knew["outcome"]["key"] not in outcome.milder_than(result["outcome"]["key"])
    assert (knew["score"] >= 20) == (days <= 30 or unfinished and days <= 180)


def test_the_same_thing_found_twice_counts_once(site, monkeypatch):
    _, once = _investigate(site, monkeypatch, 2, TRACE, AGE)
    _, twice = _investigate(site, monkeypatch, 2, TRACE, AGE, TRACE, AGE, raw=PARCEL + "\n")
    assert twice["score"] == once["score"]


def test_two_new_addresses_with_one_name_are_one_sign():
    def aged(domain, days):
        return reputation.age_finding(domain, days)
    seen = {"findings": [vars(aged("maplecafe.example", 90)), None, {"detail": 5}]}
    found = [aged("maplecafe.test", 5), aged("harbour-lane.example", 90)]
    agent._count_twins_once(seen, found)
    assert [f.weight for f in found] == [15, 10]     # 10 of the 25 was counted before
    found = [aged("maplecafe.test", 90), aged("maplecafe.example", 5)]
    agent._count_twins_once({}, found)
    assert [f.weight for f in found] == [25]


@pytest.mark.parametrize("reviews", [
    [["maplecafe.test"], ["maplecafe.invalid"]],
    [["maplecafe.test", "harbour-lane.example"], ["maplecafe.invalid", "maplecafe.test"], ["maplecafe.invalid"]],
    [["maplecafe.example"], ["maplecafe.test"], ["maplecafe.invalid", "harbour-lane.example"]],
])
def test_one_name_stays_one_sign_over_several_investigations(reviews):
    """The scan knew one address was 90 days old (10 points), the others are 5 days old (25)."""
    def aged(site):
        return reputation.age_finding(site, 90 if site == "maplecafe.example" else 5)
    first = [aged("maplecafe.example")]
    case = SimpleNamespace(score=10, findings=first, confidence="", verdict=outcome.verdict_for(10), rules_verdict="")
    for sites in reviews:
        found = [aged(site) for site in sites]
        agent._count_twins_once({"findings": [vars(f) for f in case.findings]}, found)
        open_link.count_findings(case, found)
    maple = sum(f.weight for f in case.findings if f.detail.startswith("maplecafe."))
    others = 25 * any("harbour-lane.example" in sites for sites in reviews)
    assert (maple, case.score) == (25, 25 + others)


def test_a_known_name_never_hides_another_new_site():
    seen = {"findings": [vars(reputation.age_finding("maplecafe.example", 5))]}
    found = [reputation.age_finding(site, 90) for site in ("maplecafe.test", "harbour-lane.example")]
    agent._count_twins_once(seen, found)
    assert [f.detail.split()[0] for f in found] == ["harbour-lane.example"]


def test_a_page_the_investigation_opened_is_not_called_fine(site, monkeypatch):
    page = {"landed_on": "harbour-lane.example", "threat_level": "malicious", "threat_signals": ["asks for a password"],
            "has_password_field": True}
    _, result = _investigate(site, monkeypatch, None, ("open_in_sandbox", {"url": "link-1"}), page=page)
    assert result["outcome"]["key"] == "cant_confirm"
    assert "genuine" not in result["summary"]


def test_a_shared_site_is_not_judged_by_its_age(monkeypatch):
    monkeypatch.setattr(reputation, "domain_age_days", lambda domain: 3)
    found = []
    for domain in ("github.io", "harbour-lane.example"):
        asyncio.run(agent.run_tool("domain_age", {"domain": domain}, [domain], None, found))
    assert [f.title for f in found] == ["Newly registered domain"]
    agent._count(found, None, Finding(INFO, "Domain age", "", 0, "reputation"))
    assert len(found) == 1

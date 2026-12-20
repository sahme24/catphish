"""tools/benchmark: the parts that decide what is counted, and the guard that
keeps the online run away from the links. No download or network is used."""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path

import pytest

from tools.benchmark import online, prepare, report

from tools.benchmark import __main__ as cli

ROOT = Path(__file__).resolve().parents[1]


def test_filter_headers_from_the_collection_go_before_scanning():
    raw = (b"From: a@example.com\nX-Spam-Status: No, hits=-2.1\n\tAWL,BAYES_00\nSubject: hi\n"
           b"X-Razor-Id: 1\nX-Mailer: mutt\n\nX-Spam-Status: stays in the body\n")
    cleaned = prepare.strip_filter_headers(raw)
    assert b"hits=-2.1" not in cleaned and b"AWL,BAYES_00" not in cleaned and b"X-Razor" not in cleaned
    assert b"From: a@example.com\nSubject: hi\nX-Mailer: mutt\n\nX-Spam-Status: stays in the body\n" == cleaned


def test_duplicates_are_the_same_words_whatever_the_case_and_spacing():
    assert prepare.fingerprint("Your PARCEL is  waiting!") == prepare.fingerprint("your parcel is waiting")
    assert prepare.fingerprint("your parcel is waiting") != prepare.fingerprint("your parcel was waiting")


def test_email_text_reads_subject_and_both_kinds_of_body():
    raw = (b"Subject: Account notice\nMIME-Version: 1.0\nContent-Type: multipart/alternative; boundary=b\n\n"
           b"--b\nContent-Type: text/plain\n\nplain words\n--b\nContent-Type: text/html\n\n"
           b"<p>html <b>words</b></p><script>hidden()</script>\n--b--\n")
    text = prepare.email_text(raw)
    assert "Account notice" in text and "plain words" in text and "html" in text
    assert "hidden()" not in text


def _row(label, scores):
    return {"label": label, "scores": scores}


def test_ablation_counts_what_only_one_part_catches_and_the_false_alarms_it_adds():
    rows = [
        _row("scam", {"full": 50, "links": 10, "wording": 50}),     # only links catch it
        _row("scam", {"full": 25, "links": 25, "wording": 25}),     # caught either way
        _row("scam", {"full": 0, "links": 0, "wording": 0}),        # missed
        _row("ordinary", {"full": 20, "links": 20, "wording": 0}),  # wording's false alarm
        _row("ordinary", {"full": 0, "links": 0, "wording": 0}),
    ]
    table = {row["part"]: row for row in report.ablation(rows, warn=20, likely=45)}
    assert table["links"]["unique_catches"] == 1 and table["links"]["false_alarms_added"] == 0
    assert table["links"]["lifts_to_likely_scam"] == 1
    assert table["wording"]["unique_catches"] == 0 and table["wording"]["false_alarms_added"] == 1
    assert table["links"]["caught_without"]["hits"] == 1
    head = report.headline(rows, "full", 20, 45)
    assert (head["caught"]["hits"], head["caught"]["total"]) == (2, 3)
    assert (head["false_alarms"]["hits"], head["false_alarms"]["total"]) == (1, 2)
    assert 0 < head["caught"]["low"] < 2 / 3 < head["caught"]["high"] < 1


def test_the_online_summary_compares_with_and_without_lookups():
    rows = [
        {"channel": "sms", "label": "spam", "offline": 10, "online": 30, "asked": {"rdap": [2, 1]}},
        {"channel": "sms", "label": "ordinary", "offline": 0, "online": 0, "asked": {"rdap": [1, 1]}},
        {"channel": "sms", "label": "spam", "offline": 25, "online": 25, "with_ai": 60, "asked": {}},
    ]
    sms = report._online(rows, 20, 45)["sms"]
    assert sms["scores_changed"] == 1
    assert (sms["offline"]["caught"]["hits"], sms["online"]["caught"]["hits"]) == (1, 2)
    assert sms["with_ai"]["caught"]["total"] == 1
    assert sms["asked"] == {"rdap": 3}


def test_the_report_splits_out_messages_never_used_in_tuning(tmp_path):
    (tmp_path / "prepared").mkdir()
    (tmp_path / "results").mkdir()
    marked = [{"id": "a", "tuned_on": "pool", "words_sha256": "ha"}, {"id": "b", "words_sha256": "hb"},
              {"id": "c", "words_sha256": "hc"}]
    (tmp_path / "prepared" / "messages.jsonl").write_text("".join(json.dumps(m) + "\n" for m in marked))
    scores = {"full": 0, "fuzzy signatures": 0}
    rows = [{"id": i, "channel": "email", "label": "ordinary", "part": "easy_ham", "scores": dict(scores),
             "fired": [], "seconds": 0.1, "words_sha256": "h" + i} for i in "ab"]
    rows.append({"id": "c", "channel": "email", "label": "scam", "part": "2025",
                 "scores": dict(scores), "fired": [], "seconds": 0.1, "words_sha256": "hc"})
    rows[0]["scores"]["full"] = 30
    meta = {"thresholds": {"suspicious_at": 20, "malicious_at": 45}}
    (tmp_path / "results" / "offline.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in [meta, *rows]))
    # Without the tuning lists, "never used in tuning" can't be claimed.
    assert report.summarise(tmp_path)["email"]["never_tuned_on"] is None
    (tmp_path / "prepared" / "summary.json").write_text(json.dumps({"tuned_on_files": ["pool.txt"]}))
    # The tuning pools alone aren't enough: the private tuning set was not checked.
    assert report.summarise(tmp_path)["email"]["never_tuned_on"] is None
    (tmp_path / "prepared" / "summary.json").write_text(json.dumps(
        {"tuned_on_files": ["pool.txt"], "known_files": ["set.jsonl"]}))
    email = report.summarise(tmp_path)["email"]
    assert email["full"]["false_alarms"]["hits"] == 1
    assert (email["never_tuned_on"]["false_alarms"]["hits"], email["never_tuned_on"]["false_alarms"]["total"]) == (0, 1)
    assert "not checked" not in report.markdown(report.summarise(tmp_path)).split("### Text")[0]


def test_a_part_that_never_ran_says_so_instead_of_showing_no_effect():
    rows = [_row("scam", {"full": 30, "SpamAssassin": 30, "links": 10}),
            _row("ordinary", {"full": 0, "SpamAssassin": 0, "links": 0})]
    table = {row["part"]: row for row in report.ablation(rows, warn=20, likely=45)}
    assert table["SpamAssassin"]["did_not_run"] and table["SpamAssassin"]["ran_on"] == 0
    assert not table["links"]["did_not_run"] and table["links"]["ran_on"] is None
    assert "did not run" in report._part_row(table["SpamAssassin"], "x")
    rows[0]["ran"] = ["spamassassin"]
    table = {row["part"]: row for row in report.ablation(rows, warn=20, likely=45)}
    assert table["SpamAssassin"]["ran_on"] == 1 and not table["SpamAssassin"]["did_not_run"]


def test_the_benchmark_workers_keep_the_network_blocked():
    # The guard must outlive garbage collection inside a worker.
    import subprocess
    probe = (
        "import gc, socket\n"
        "from tools.benchmark import run\n"
        "run._setup()\n"
        "gc.collect()\n"
        "try:\n"
        "    socket.create_connection(('127.0.0.1', 9), timeout=1)\n"
        "    print('open')\n"
        "except Exception as e:\n"
        "    print(type(e).__name__)\n")
    out = subprocess.run([sys.executable, "-c", probe], cwd=str(ROOT), capture_output=True, text=True, timeout=120)
    assert out.stdout.strip().splitlines()[-1] == "NetworkBlocked", out.stderr[-500:]


def test_the_online_sample_is_fixed_capped_and_balanced():
    rows = [{"id": f"{c}{label}{i}", "channel": c, "label": label}
            for c in ("email", "sms") for label in ("scam", "ordinary") for i in range(300)]
    picked = online.sample(rows, 200)
    assert len(picked) == 200 and picked == online.sample(rows, 200)
    assert sum(r["label"] != "ordinary" for r in picked) == 100
    assert sum(r["channel"] == "sms" for r in picked) == 100


def test_lookup_caps_stop_calls_past_the_limit():
    limiter = online._Limiter({"virustotal": (2, 0.0)})
    calls = []
    lookup = limiter.wrap("virustotal", lambda domain: calls.append(domain) or "answer")
    assert [lookup("a"), lookup("b"), lookup("c")] == ["answer", "answer", None]
    assert calls == ["a", "b"] and limiter.summary()["virustotal"]["skipped"] == 1


def test_lookup_outcomes_tell_answers_from_failures_and_skips():
    from threadline import reputation
    from threadline.models import OK
    limiter = online._Limiter({"virustotal": (4, 0.0), "rdap": (2, 0.0)})
    replies = iter([reputation.Finding(OK, "VirusTotal clean", "", category="reputation"),
                    reputation.lookup_failed("VirusTotal", 429), None])

    def boom(domain):
        raise TimeoutError
    vt = limiter.wrap("virustotal", lambda domain: next(replies))
    assert vt("a").title == "VirusTotal clean"
    vt("b")
    assert vt("c") is None
    with pytest.raises(TimeoutError):
        limiter.wrap("virustotal", boom)("d")
    rdap = limiter.wrap("rdap", lambda domain: None)
    rdap("e"), rdap("f"), rdap("g")
    counts = limiter.summary()
    assert counts["virustotal"] == {"answered": 1, "nothing_known": 1, "failed": 2, "skipped": 0}
    assert counts["rdap"] == {"answered": 0, "nothing_known": 0, "failed": 2, "skipped": 1}


@pytest.fixture
def guard():
    online._Guard.hosts = {"www.virustotal.com"}
    online._Guard.addresses = {"203.0.113.7"}
    online._Guard.on = True
    yield online._Guard
    online._Guard.on = False
    online._Guard.hosts, online._Guard.addresses = set(), set()


def test_the_online_guard_lets_only_the_lookup_services_through(guard):
    guard.hook("socket.getaddrinfo", ("www.virustotal.com", 443))
    guard.hook("socket.getaddrinfo", ("rdap.verisign.com", 443))     # registries answer RDAP
    guard.hook("socket.connect", (None, ("203.0.113.7", 443)))
    for event, args in (("socket.getaddrinfo", ("paypa1-login.example", 443)),
                        ("socket.getaddrinfo", (b"evil.example", 80)),
                        ("socket.connect", (None, ("198.51.100.9", 443))),   # a bare IP link
                        ("socket.connect", (None, ("203.0.113.7", 80)))):
        with pytest.raises(online.Refused):
            guard.hook(event, args)


def test_the_online_run_refuses_more_than_200_messages_or_no_budget(tmp_path):
    with pytest.raises(SystemExit):
        online.main(["--data", str(tmp_path), "--max-usd", "1", "--limit", "201"])
    with pytest.raises(SystemExit):
        online.main(["--data", str(tmp_path), "--max-usd", "0"])


def test_the_labelled_folder_benchmark_still_runs(tmp_path, monkeypatch, capsys):
    (tmp_path / "phish").mkdir()
    (tmp_path / "legit").mkdir()
    (tmp_path / "phish" / "one.txt").write_text("Your parcel is held. Pay the fee at http://parcel-fee.example/pay")
    (tmp_path / "legit" / "two.txt").write_text("See you at noon for lunch.")
    monkeypatch.setattr(socket.socket, "connect", lambda *a: (_ for _ in ()).throw(OSError("no network")))
    out = tmp_path / "out.json"
    cli.main([str(tmp_path), "--json", str(out)])
    result = json.loads(out.read_text())
    assert (result["phish"], result["legit"]) == (1, 1)
    assert "Phish caught" in capsys.readouterr().out
    assert sys.argv[1:] != [str(tmp_path), "--json", str(out)]     # put back afterwards


def test_online_lookups_refuse_anything_but_the_public_collections():
    online._only_public([{"collection": "nazario"}, {"collection": "uci_sms"}])
    with pytest.raises(SystemExit):
        online._only_public([{"collection": "nazario"}, {"collection": "owner_inbox"}])


def test_texts_are_only_called_clean_when_every_list_was_checked(tmp_path):
    (tmp_path / "prepared").mkdir()
    (tmp_path / "results").mkdir()
    (tmp_path / "prepared" / "messages.jsonl").write_text(json.dumps({"id": "t", "words_sha256": "ht"}) + "\n")
    row = {"id": "t", "channel": "sms", "label": "spam", "part": "sms", "fired": [], "seconds": 0.1,
           "scores": {"full": 30, "fuzzy signatures": 30}, "words_sha256": "ht"}
    meta = {"thresholds": {"suspicious_at": 20, "malicious_at": 45}}
    (tmp_path / "results" / "offline.jsonl").write_text(json.dumps(meta) + "\n" + json.dumps(row) + "\n")
    lists = {"tuned_on_files": ["pool"], "built_from_files": ["source"], "known_files": ["set"]}
    for missing in lists:
        given = {k: v for k, v in lists.items() if k != missing}
        (tmp_path / "prepared" / "summary.json").write_text(json.dumps(given))
        assert report.summarise(tmp_path)["sms"]["clean"] is None, missing
    (tmp_path / "prepared" / "summary.json").write_text(json.dumps(lists))
    assert report.summarise(tmp_path)["sms"]["clean"]["caught"]["hits"] == 1


def test_pictures_count_as_not_run_when_no_text_could_be_read(monkeypatch):
    from email.message import EmailMessage

    from threadline import ocr
    from tools.benchmark import run
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "a@example.com", "b@example.com", "Picture"
    msg.set_content("See the picture.")
    msg.add_attachment(b"\x89PNG\r\n\x1a\n" + b"0" * 64, maintype="image", subtype="png", filename="p.png")
    row = {"id": "x", "collection": "c", "part": "p", "label": "ordinary", "channel": "email",
           "raw_b64": __import__("base64").b64encode(msg.as_bytes()).decode()}
    monkeypatch.setattr(ocr, "is_available", lambda: False)
    result = run._score(row)
    assert "images" in result["tried"] and "images" not in result["ran"]
    meta_rows = [{**result, "label": "ordinary"}]
    table = {r["part"]: r for r in report.ablation(meta_rows, warn=20, likely=45)}
    assert table["pictures (OCR)"]["did_not_run"]


def test_results_from_before_a_new_prepare_are_not_called_unseen(tmp_path):
    # Two texts are scored. Then prepare is rerun with a tuning list that
    # holds the first one: it is left out, and the second one takes its id.
    # The old results must not be read against the new marks.
    (tmp_path / "prepared").mkdir()
    (tmp_path / "results").mkdir()
    lists = {"tuned_on_files": ["pool"], "built_from_files": ["source"], "known_files": ["set"]}
    (tmp_path / "prepared" / "summary.json").write_text(json.dumps(lists))
    texts = {"uci_sms-spam-00000": "words-of-first", "uci_sms-spam-00001": "words-of-second"}
    meta = {"thresholds": {"suspicious_at": 20, "malicious_at": 45}}
    results = [{"id": i, "channel": "sms", "label": "spam", "part": "sms", "fired": [], "seconds": 0.1,
                "scores": {"full": 30, "fuzzy signatures": 30}, "words_sha256": h} for i, h in texts.items()]
    (tmp_path / "results" / "offline.jsonl").write_text("".join(json.dumps(r) + "\n" for r in [meta, *results]))

    def prepared(rows):
        (tmp_path / "prepared" / "messages.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    prepared([{"id": i, "words_sha256": h} for i, h in texts.items()])
    assert report.summarise(tmp_path)["sms"]["clean"]["caught"]["total"] == 2
    prepared([{"id": "uci_sms-spam-00000", "words_sha256": "words-of-second"}])
    summary = report.summarise(tmp_path)
    assert summary["sms"]["clean"] is None
    assert summary["leakage_checked"]["results_match_prepared"] is False
    assert "not checked" in report.markdown(summary)

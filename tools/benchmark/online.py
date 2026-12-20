"""What outside lookups and the AI review add, on a small capped sample.

    python -m tools.benchmark online --max-usd 0.50 [--limit 200] [--no-ai] [--dry-run]

Off by default and never part of `run`. It takes at most 200 prepared messages
(half scams or spam, half ordinary, fixed seed) and scans each one twice: as in
the offline run, and with outside lookups on. Then, if a key is set and
--no-ai isn't given, the AI review reads the online result, as on the site.

What it never does:

- open or trace a link: link tracing and the link sandbox are switched off,
  and a network guard lets this process reach only the lookup services and the
  AI provider below, on port 443. Anything else stops the run;
- go over --max-usd on the AI. Before each call it checks the most that call
  could cost (as tools/evals does) and stops if that would not fit;
- use more lookups than the caps below. The caps leave most of a free-tier
  day for the live site when it runs with the same keys.

Keys are read from the environment (VT_API_KEY, ABUSEIPDB_API_KEY,
URLHAUS_API_KEY, HYBRID_ANALYSIS_API_KEY, ANTHROPIC_API_KEY) and never printed.
A service without a key is skipped and reported as not run. Results go to
DATA/results/online.jsonl with ids, scores, counts and cost only.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import threading
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SEED = 20261220

# service -> (reputation.py function, host(s) it calls, most calls per run,
# least seconds between two calls). VirusTotal's free tier allows 4 a minute
# and 500 a day; AbuseIPDB's 1,000 checks a day.
SERVICES = {
    "rdap": ("domain_age_days", ("rdap.org",), 400, 1.0),
    "virustotal": ("_virustotal_domain", ("www.virustotal.com",), 100, 16.0),
    "abuseipdb": ("_abuseipdb", ("api.abuseipdb.com",), 100, 1.0),
    "urlhaus": ("_urlhaus", ("urlhaus-api.abuse.ch",), 300, 0.5),
    "hybrid_analysis": ("_hybrid_analysis_hash", ("www.hybrid-analysis.com",), 50, 2.0),
}
AI_HOST = "api.anthropic.com"
_LOOKUPS = {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"}
_TRAFFIC = {"socket.connect", "socket.sendto", "socket.sendmsg"}


class Refused(RuntimeError):
    pass


class _Guard:
    """Allow DNS for known service hosts and connections on port 443 only.
    RDAP answers redirect to the registry's own RDAP server, so any host
    named rdap.* is allowed too."""
    on = False
    hosts: set = set()
    addresses: set = set()      # what the allowed hosts' names resolved to
    refused = 0

    @classmethod
    def allowed_host(cls, host) -> bool:
        if isinstance(host, bytes):
            host = host.decode("ascii", "replace")
        host = str(host).lower().rstrip(".")
        return host in cls.hosts or host.startswith("rdap.") or ".rdap." in host

    @classmethod
    def hook(cls, event: str, args: tuple) -> None:
        if not cls.on or (event not in _LOOKUPS and event not in _TRAFFIC):
            return
        if event in _LOOKUPS and cls.allowed_host(args[0]):
            return
        if (event == "socket.connect" and type(args[1]) is tuple and len(args[1]) >= 2
                and args[1][1] == 443 and args[1][0] in cls.addresses):
            return
        cls.refused += 1
        raise Refused("a connection outside the allowed services was refused")


def _remember_addresses() -> None:
    """Only an address an allowed name resolved to may be connected to, so a
    link written as a bare IP address can never be reached."""
    import socket
    lookup = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        found = lookup(host, *args, **kwargs)
        if _Guard.on and _Guard.allowed_host(host):
            _Guard.addresses.update(item[4][0] for item in found)
        return found
    socket.getaddrinfo = getaddrinfo


class _Limiter:
    """Caps the calls each lookup makes in this run, spaces them out, and
    counts how each one ended.

    Outcomes, per service:
      skipped        the cap was reached, so no call was made
      failed         the call raised, or the service gave no usable answer
                     (an HTTP error, a timeout, a rejected key)
      nothing_known  the service answered that it has no record (keyed
                     services only; for RDAP no record means no answer, so
                     it counts as failed)
      answered       the service answered with something about the item
    The scanner's own activity list can't tell these apart, so only these
    counts are reported."""

    OUTCOMES = ("answered", "nothing_known", "failed", "skipped")

    def __init__(self, caps: dict):
        self.caps = caps
        self.used: Counter = Counter()
        self.outcomes: dict = {}
        self.last: dict = {}
        self.lock = threading.Lock()

    def _count(self, service: str, outcome: str) -> None:
        with self.lock:
            per = self.outcomes.setdefault(service, Counter())
            per[outcome] += 1

    def wrap(self, service: str, function):
        cap, gap = self.caps[service]

        from threadline.models import Finding
        from threadline.reputation import _is_lookup_failure

        def limited(*args, **kwargs):
            with self.lock:
                over = self.used[service] >= cap
                if not over:
                    self.used[service] += 1
                    wait = self.last.get(service, 0.0) + gap - time.monotonic()
                    self.last[service] = time.monotonic() + max(0.0, wait)
            if over:
                self._count(service, "skipped")
                return None
            if wait > 0:
                time.sleep(wait)
            try:
                result = function(*args, **kwargs)
            except Exception:
                self._count(service, "failed")
                raise
            if result is None:
                self._count(service, "failed" if service == "rdap" else "nothing_known")
            elif isinstance(result, Finding) and _is_lookup_failure(result):
                self._count(service, "failed")
            else:
                self._count(service, "answered")
            return result
        return limited

    def summary(self) -> dict:
        return {s: {o: self.outcomes.get(s, Counter())[o] for o in self.OUTCOMES}
                for s in sorted(set(self.used) | set(self.outcomes))}


def _only_public(rows: list[dict]) -> None:
    """Online lookups send links and addresses to outside services, so they
    run on the public collections only, never on a private mailbox."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        from .sources import COLLECTIONS
    except ImportError:
        from sources import COLLECTIONS
    private = {r.get("collection") for r in rows} - set(COLLECTIONS)
    if private:
        raise SystemExit("online lookups only run on the public collections; "
                         f"found {len(private)} other collection(s), stopping")


def sample(rows: list[dict], limit: int) -> list[dict]:
    """Up to `limit` messages: per channel, half bad and half ordinary."""
    rng = random.Random(SEED)
    picked = []
    channels = sorted({r["channel"] for r in rows})
    each = max(1, limit // (2 * len(channels)))
    for channel in channels:
        for bad in (True, False):
            pool = [r for r in rows if r["channel"] == channel and (r["label"] != "ordinary") == bad]
            picked += rng.sample(pool, min(each, len(pool)))
    return picked[:limit]


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Lookups and AI review on a capped sample.")
    parser.add_argument("--data", type=Path, default=ROOT / ".benchmark-data")
    parser.add_argument("--limit", type=int, default=200)
    parser.add_argument("--max-usd", type=float, required=True, help="most the AI review may cost")
    parser.add_argument("--model", default="claude-haiku-5-5")
    parser.add_argument("--effort", default="high")
    parser.add_argument("--no-ai", action="store_true")
    parser.add_argument("--dry-run", action="store_true", help="say what would run, call nothing")
    for service, (_, _, cap, _) in SERVICES.items():
        parser.add_argument(f"--max-{service.replace('_', '-')}", type=int, default=cap)
    args = parser.parse_args(argv)
    if not 0 < args.limit <= 200:
        raise SystemExit("--limit must be between 1 and 200")
    if not args.max_usd > 0:
        raise SystemExit("--max-usd must be above 0")

    # Never open or trace a link, whatever the environment says.
    os.environ["REPORTIT_REDIRECTS"] = "off"
    os.environ["REPORTIT_SANDBOX"] = "off"
    sys.path.insert(0, str(ROOT))
    import base64

    from threadline import ai, reputation
    from threadline.scanner import scan
    from threadline.sms import scan_sms
    from tools.evals.runner import Target

    keys = {"virustotal": "VT_API_KEY", "abuseipdb": "ABUSEIPDB_API_KEY",
            "urlhaus": "URLHAUS_API_KEY", "hybrid_analysis": "HYBRID_ANALYSIS_API_KEY"}
    have = {s: bool(os.environ.get(k, "").strip()) for s, k in keys.items()}
    have["rdap"] = True
    ai_on = not args.no_ai and bool(os.environ.get("ANTHROPIC_API_KEY", "").strip())
    rows = [json.loads(line) for line in (args.data / "prepared" / "messages.jsonl").open(encoding="utf-8")]
    _only_public(rows)
    picked = sample(rows, args.limit)
    plan = {"messages": len(picked), "lookups": {s: ("on, at most %d calls" % getattr(args, f"max_{s}"))
                                                 if have[s] else "not run: no key" for s in SERVICES},
            "ai": f"{args.model} at {args.effort}, at most ${args.max_usd:.2f}" if ai_on else "not run"}
    print(json.dumps(plan, indent=1), file=sys.stderr)
    if args.dry_run:
        return

    caps = {s: (getattr(args, f"max_{s}"), SERVICES[s][3]) for s in SERVICES}
    limiter = _Limiter(caps)
    for service, (name, hosts, _, _) in SERVICES.items():
        setattr(reputation, name, limiter.wrap(service, getattr(reputation, name)))
        _Guard.hosts.update(hosts)
    if ai_on:
        _Guard.hosts.add(AI_HOST)
    _remember_addresses()
    sys.addaudithook(_Guard.hook)
    target = Target(args.model, args.effort) if ai_on else None
    spent = 0.0
    stopped = ""
    out = []
    from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT
    with (target.applied() if target else _nothing()):
        for number, row in enumerate(picked, 1):
            raw = base64.b64decode(row["raw_b64"]) if row["channel"] == "email" else None

            def scan_it(offline: bool):
                if raw is not None:
                    return scan(raw, offline=offline)
                return scan_sms(row["text"], "", offline=offline)
            offline_case = scan_it(True)
            _Guard.on = True
            try:
                online_case = scan_it(False)
            finally:
                _Guard.on = False
            result = {"id": row["id"], "label": row["label"], "channel": row["channel"],
                      "offline": offline_case.score, "online": online_case.score,
                      # How many items each check tried. Whether they got an answer is
                      # only known from the limiter's counts in the summary line.
                      "tried": {a["what"]: a["count"] for a in online_case.activity
                                if isinstance(a, dict) and a.get("count")}}
            if target and not stopped:
                evidence = online_case.to_dict()
                evidence["sandbox"] = []
                worst = target.worst_cost(ai.review_prompt(evidence))
                if spent + worst > args.max_usd:
                    stopped = f"budget: ${spent:.4f} used, the next call could cost ${worst:.4f}"
                else:
                    _Guard.on = True
                    try:
                        with ai.collect_usage() as calls:
                            opinion = ai.analyze_case(evidence)
                        shown = ai.apply_opinion(online_case.score, opinion, online_case.findings)
                        result["with_ai"] = shown["score"]
                    except Exception as e:
                        result["ai_error"] = type(e).__name__
                        calls = calls if "calls" in locals() else []
                    finally:
                        _Guard.on = False
                    costs = [c.get("usd") for c in calls]
                    known = bool(costs) and all(c is not None for c in costs)
                    spent += sum(costs) if known else worst
            out.append(result)
            if number % 20 == 0:
                print(f"{number}/{len(picked)}, AI ${spent:.4f}", file=sys.stderr, flush=True)

    summary = {"thresholds": {"suspicious_at": SUSPICIOUS_AT, "malicious_at": MALICIOUS_AT},
               "plan": plan, "lookups_used": dict(limiter.used),
               "lookups": limiter.summary(),
               "refused_connections": _Guard.refused, "ai_usd": round(spent, 4), "stopped": stopped}
    path = args.data / "results" / "online.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        f.write(json.dumps(summary) + "\n")
        for result in out:
            f.write(json.dumps(result) + "\n")
    print(path)


class _nothing:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


if __name__ == "__main__":
    main()

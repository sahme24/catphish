"""Runs the labelled set through the same code as a live scan, within a budget.

For each message: the built-in rules offline, then ai.analyze_case, then
ai.apply_opinion, which is what the site does. Results are saved after every
call, so a stopped run carries on where it was.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import anthropic
import requests

from threadline import ai, openrouter, userkey
from threadline.scanner import MALICIOUS_AT, SUSPICIOUS_AT, scan
from threadline.sms import scan_sms

from . import guard
from .dataset import Sample

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

EFFORTS = ("low", "medium", "high", "xhigh", "max")
REPO = Path(__file__).resolve().parents[2]

# Added to the worst-case input for what the provider wraps around a request
# (the JSON schema instructions, message framing).
_EXTRA_INPUT = 2000
# Stop after this many failed calls in a row: the provider is down, or the
# account is out of money, and more tries won't help.
_MAX_FAILURES = 3
# For the estimate only. The worst case never uses these guesses.
_CHARS_PER_TOKEN = 3.2
_GUESSED_OUTPUT = {"low": 500, "medium": 900, "high": 1800, "xhigh": 4000, "max": 8000}


def _longest_system() -> str:
    """The longer of the email and text instructions, so a cost limit
    holds for either channel."""
    return max(ai.system_prompt({"kind": "email"}), ai.system_prompt({"kind": "sms"}), key=len)


class RunError(Exception):
    """The run can't start or had to stop. Safe to print."""


# ------------------------------------------------------------- the model

@dataclass
class Target:
    """One model at one effort."""
    model: str
    effort: str

    def __post_init__(self) -> None:
        if self.effort not in EFFORTS:
            raise RunError("effort must be one of " + ", ".join(EFFORTS))
        if self.openrouter and self.effort != "medium":
            raise RunError("threadline/openrouter.py always asks for medium effort, so use "
                           "--effort medium for an OpenRouter model")
        for name in self.attempts():
            if name not in ai.PRICES:
                raise RunError(f"no price is known for {name}. Add it to PRICES in "
                               "threadline/ai.py, or the budget can't be enforced")

    @property
    def openrouter(self) -> bool:
        return "/" in self.model

    @property
    def host(self) -> str:
        return "openrouter.ai" if self.openrouter else "api.anthropic.com"

    @property
    def max_output(self) -> int:
        return openrouter._MAX_TOKENS if self.openrouter else ai.MAX_TOKENS

    def attempts(self) -> list[str]:
        """Every model one call can bill: this one, then any refusal backup."""
        if self.openrouter:
            return [self.model]
        backup = ai.refusal_backup(self.model, ai._FALLBACK_MODEL)
        return [self.model] + [b["model"] for b in backup.get("fallbacks", [])]

    def worst_cost(self, prompt: str) -> float:
        """More than one call can cost. A token is never shorter than one
        byte, so the request's size in bytes is an upper limit on its input
        tokens. Output is the request's own limit. A refusal can bill both
        the model and its backup, and the backup may read what came first."""
        sent = _longest_system() + prompt + json.dumps(ai._SCHEMA)
        size = len(sent.encode("utf-8")) + _EXTRA_INPUT
        total = 0.0
        for number, name in enumerate(self.attempts()):
            total += ai.call_cost(name, size + number * self.max_output, self.max_output)
        return total

    def likely_cost(self, prompt: str, tier: str, output: int | None = None) -> float:
        size = len(_longest_system() + prompt + json.dumps(ai._SCHEMA)) / _CHARS_PER_TOKEN
        effort = "low" if tier == "fast" and not self.openrouter else self.effort
        return ai.call_cost(self.model, math.ceil(size), output or _GUESSED_OUTPUT[effort])

    def key(self) -> userkey.UserKey | None:
        """The key for a paid run. Claude reads its key from the environment
        inside ai.py, as on the site, so only its presence is checked."""
        name = "OPENROUTER_API_KEY" if self.openrouter else "ANTHROPIC_API_KEY"
        value = os.environ.get(name, "").strip()
        if value == "":
            raise RunError(f"{name} is not set")
        if self.openrouter:
            return userkey.UserKey(value, userkey.OPENROUTER, self.model)
        return None

    @contextmanager
    def applied(self):
        """Point ai.py at this model, and put its settings back afterwards."""
        before = ai._MODEL, ai._FAST_MODEL, ai._EFFORT
        if not self.openrouter:
            # No separate model for obvious cases: one model is on test.
            ai._MODEL, ai._FAST_MODEL, ai._EFFORT = self.model, "", self.effort
        try:
            yield
        finally:
            ai._MODEL, ai._FAST_MODEL, ai._EFFORT = before


class _MeteredRequests:
    """Stands in for `requests` inside threadline/openrouter.py during a
    test. That module returns only the answer's text, so this reads the
    token counts on the way past. It also adds a price ceiling, because
    OpenRouter may otherwise pick a dearer host for the same model."""

    def __init__(self, model: str) -> None:
        self.model = model
        self.usage: dict | None = None

    def post(self, url, json=None, **options):
        if url != openrouter.URL:
            raise RunError("OpenRouter was called at an unexpected address")
        price_in, price_out, _read, _write = ai.PRICES[self.model]
        body = dict(json)
        body["provider"] = {**body.get("provider", {}),
                            "max_price": {"prompt": price_in, "completion": price_out}}
        response = requests.post(url, json=body, **options)
        try:
            usage = response.json().get("usage")
        except (ValueError, AttributeError):
            usage = None
        self.usage = usage if type(usage) is dict else None
        return response

    def fill(self, call: dict) -> None:
        if self.usage is None:
            return
        tokens_in, tokens_out = self.usage.get("prompt_tokens"), self.usage.get("completion_tokens")
        if type(tokens_in) is not int or type(tokens_out) is not int:
            return
        billed = self.usage.get("cost")
        call.update({"input": tokens_in, "output": tokens_out,
                     "usd": float(billed) if type(billed) in (int, float)
                     else ai.call_cost(self.model, tokens_in, tokens_out)})


@contextmanager
def _metered(target: Target):
    if not target.openrouter:
        yield None
        return
    meter = _MeteredRequests(target.model)
    before = openrouter.requests
    openrouter.requests = meter
    try:
        yield meter
    finally:
        openrouter.requests = before


# ------------------------------------------------------------ the messages

@dataclass
class Prepared:
    sample: Sample
    key: str
    evidence: dict
    findings: list
    rules_score: int
    rules_verdict: str
    prompt: str
    tier: str
    case_sha: str


def _key(sample: Sample) -> str:
    """What names a message in the results. Hidden ones get a code, so their
    ids never reach a file or the screen."""
    if sample.split == "hidden":
        return hashlib.sha256(b"hidden:" + sample.id.encode()).hexdigest()[:16]
    return sample.id


def prepare(samples: list[Sample]) -> list[Prepared]:
    """Run the built-in rules on every message. Free and offline."""
    out = []
    for sample in samples:
        raw = sample.read()
        blocked = guard.blocked_count()
        try:
            with guard.no_network():
                if sample.channel == "sms":
                    case = scan_sms(raw.decode("utf-8", "replace"), offline=True)
                else:
                    case = scan(raw, offline=True)
        except Exception as e:
            # The type only: the error's text could quote the message.
            name = "a hidden sample" if sample.split == "hidden" else "sample " + sample.id
            raise RunError(f"the scanner failed on {name} ({type(e).__name__})") from None
        if guard.blocked_count() != blocked:
            raise RunError("the scanner tried to use the network in offline mode. Stopped.")
        evidence = case.to_dict()
        evidence["sandbox"] = []
        prompt = ai.review_prompt(evidence)
        floor = ai.score_floor(case.score, case.findings)
        out.append(Prepared(
            sample=sample, key=_key(sample), evidence=evidence, findings=case.findings,
            rules_score=case.score, rules_verdict=case.verdict, prompt=prompt,
            tier=ai.select_tier(evidence),
            case_sha=hashlib.sha256(f"{case.score}|{floor}|{prompt}".encode()).hexdigest()))
    return out


# ------------------------------------------------------------- the results

def config_for(target: Target, split: str) -> dict:
    """Everything outside the message that can change an answer."""
    rules = [ai._SYSTEM, ai._SCHEMA, target.attempts(), target.max_output,
             ai.MAX_REDUCTION, MALICIOUS_AT, SUSPICIOUS_AT, sorted(ai.HARD_EVIDENCE),
             ai._SMS_RULES]
    config = {"model": target.model, "effort": target.effort, "split": split,
              "prompt_sha": hashlib.sha256(json.dumps(rules).encode()).hexdigest()}
    config["fingerprint"] = hashlib.sha256(
        json.dumps(config, sort_keys=True).encode()).hexdigest()[:8]
    return config


class Results:
    """One results file: one model, effort, prompt and split."""

    def __init__(self, path: Path, config: dict) -> None:
        self.path = path
        self._lock = None
        self.data = {"version": 1, "config": config, "rows": [], "failed_calls": 0,
                     "unexplained_usd": 0.0, "pending_usd": 0.0}

    @classmethod
    def open(cls, folder: Path, config: dict) -> Results:
        folder = folder.resolve()
        if folder.is_relative_to(REPO):
            raise RunError("results must be saved outside the repository, which is public")
        folder.mkdir(parents=True, exist_ok=True)
        name = "{split}-{model}-{effort}-{fingerprint}.json".format(
            **{**config, "model": config["model"].replace("/", "_")})
        results = cls(folder / name, config)
        results._take_lock()
        if results.path.exists():
            results.data = load_results(results.path)
        # A call was under way when the last run died. It may have been
        # billed, so count it in full.
        if results.data["pending_usd"]:
            results.data["unexplained_usd"] += results.data["pending_usd"]
            results.data["pending_usd"] = 0.0
            results.save()
        return results

    def _take_lock(self) -> None:
        if fcntl is None:
            return
        self._lock = open(self.path.with_suffix(".lock"), "w")
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.close()
            raise RunError("another run is using this results file") from None

    def close(self) -> None:
        if self._lock is not None:
            self._lock.close()
            self._lock = None

    def save(self) -> None:
        temporary = self.path.with_suffix(".tmp")
        with open(temporary, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, self.path)

    @property
    def spent(self) -> float:
        """Dollars counted against the budget, over every run of this file.
        Calls whose real cost is unknown count at their worst case."""
        return (sum(row["budget_usd"] for row in self.data["rows"]) +
                self.data["unexplained_usd"] + self.data["pending_usd"])


def load_results(path: Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise RunError(f"{path} is not a readable results file") from None
    if type(data) is not dict or data.get("version") != 1 or "rows" not in data:
        raise RunError(f"{path} is not a results file from this tool")
    return data


# ------------------------------------------------------------- the hidden log

def log_hidden_use(log: Path, use: str, **details) -> int:
    """Note one look at the hidden split, and return how many there have
    been. Every look makes it a little less of a surprise test."""
    entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "use": use, **details}
    try:
        with open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        return len(log.read_text(encoding="utf-8").splitlines())
    except OSError:
        raise RunError(f"can't write {log}, and the hidden split isn't used without "
                       "a record") from None


# ------------------------------------------------------------------ the calls

@dataclass
class _Answer:
    outcome: str            # ok, refusal, cut_off, malformed, timeout, failed or fatal
    opinion: dict | None = None
    billed: bool = True     # False when the provider surely didn't charge
    reason: str = ""


def _ask(item: Prepared, key) -> _Answer:
    """One real AI review, with every way it can end sorted by what the
    person would have seen and whether it can have cost money."""
    try:
        return _Answer("ok", ai.analyze_case(item.evidence, api_key=key))
    except (anthropic.APITimeoutError, requests.Timeout):
        return _Answer("timeout")
    except (anthropic.APIConnectionError, requests.RequestException) as e:
        return _Answer("failed", reason=type(e).__name__)
    except (anthropic.APIStatusError, openrouter.OpenRouterError) as e:
        status = getattr(e, "status_code", None) or 0
        # 429 and 529 (overloaded) are turned away before any work is done,
        # like every 4xx. Another 5xx could come after it, so it counts.
        free = 400 <= status < 500 or status == 529
        again = status in (408, 409, 429) or status >= 500
        return _Answer("failed" if again else "fatal", billed=not free,
                       reason=f"{type(e).__name__} (HTTP {status})"
                       + (". The key, the request or the account's credit is the problem."
                          if not again else ""))
    except ValueError as e:
        text = str(e)
        if "declined" in text:
            return _Answer("refusal")
        return _Answer("cut_off" if "cut off" in text else "malformed")
    except Exception as e:
        return _Answer("fatal", reason=type(e).__name__)


def _row(item: Prepared, run: int, answer: _Answer, call: dict, budget_usd: float) -> dict:
    """What is kept about one answer. No message, sender, link or AI text."""
    score, verdict = item.rules_score, item.rules_verdict
    if answer.opinion is not None:
        shown = ai.apply_opinion(item.rules_score, answer.opinion, item.findings)
        score, verdict = shown["score"], shown["verdict"]
    row = {"key": item.key, "run": run, "case_sha": item.case_sha,
           "label": item.sample.label, "synthetic": item.sample.synthetic,
           "rules_score": item.rules_score, "rules_verdict": item.rules_verdict,
           "ai_score": answer.opinion["risk_score"] if answer.opinion else None,
           "score": score, "verdict": verdict, "outcome": answer.outcome,
           "served_by": call.get("model"), "usd": call.get("usd"), "budget_usd": budget_usd,
           "seconds": call.get("seconds")}
    for name in ("input", "output", "cache_read", "cache_write"):
        row[name] = call.get(name)
    if item.sample.split == "dev":
        row.update({"channel": item.sample.channel, "difficulty": item.sample.difficulty,
                    "source": item.sample.source})
    return row


@contextmanager
def _quiet_usage_log():
    level = ai.usage_logger.level
    ai.usage_logger.setLevel("WARNING")
    try:
        yield
    finally:
        ai.usage_logger.setLevel(level)


def run(items: list[Prepared], target: Target, runs: int, max_usd: float,
        results: Results, say=print) -> str:
    """Make every call still missing from `results`. Returns why it stopped,
    or "" when nothing is missing."""
    if not (type(max_usd) in (int, float) and math.isfinite(max_usd) and max_usd > 0):
        raise RunError("--max-usd must be a positive number")
    done = {(row["key"], row["run"]): row["case_sha"] for row in results.data["rows"]}
    todo = []
    for number in range(1, runs + 1):
        for item in items:
            before = done.get((item.key, number))
            if before is None:
                todo.append((item, number))
            elif before != item.case_sha:
                raise RunError("the built-in rules or the message set changed since these "
                               "results were saved, so old and new answers can't be mixed. "
                               "Use another --out folder for a new test.")
    if not todo:
        return ""
    key = target.key()
    data = results.data
    failures = undone = 0
    with target.applied(), _quiet_usage_log():
        for count, (item, number) in enumerate(todo, 1):
            worst = target.worst_cost(item.prompt)
            if results.spent + worst > max_usd:
                return (f"budget: ${results.spent:.4f} of ${max_usd:.2f} is used and the next "
                        f"call could cost up to ${worst:.4f}. {len(todo) - count + 1} "
                        "call(s) not made.")
            # Saved before the call, so a crash can't hide a charge.
            data["pending_usd"] = worst
            results.save()
            blocked = guard.blocked_count()
            with ai.collect_usage() as calls, _metered(target) as meter, \
                    guard.no_network(), guard.only(target.host):
                answer = _ask(item, key)
            call = calls[0] if calls else {}
            if meter is not None:
                meter.fill(call)
            cost = call.get("usd")
            if cost is None:
                cost = worst if answer.billed else 0.0
            data["pending_usd"] = 0.0

            if guard.blocked_count() != blocked:
                data["unexplained_usd"] += cost
                results.save()
                raise RunError("something other than the AI call tried to use the network. "
                               "Stopped.")
            if answer.outcome in ("failed", "fatal"):
                data["failed_calls"] += 1
                data["unexplained_usd"] += cost
                results.save()
                failures += 1
                undone += 1
                if answer.outcome == "fatal" or failures >= _MAX_FAILURES:
                    return f"the AI provider refused or failed the call: {answer.reason}"
                time.sleep(5 * failures)
                continue
            failures = 0
            data["rows"].append(_row(item, number, answer, call, cost))
            results.save()
            if cost > worst:
                raise RunError("a call cost more than its worst case, so the budget can't be "
                               "trusted. Stopped: check PRICES in threadline/ai.py.")
            if count % 10 == 0:
                say(f"  {count}/{len(todo)} calls, ${results.spent:.4f} used")
    return f"{undone} call(s) failed. Run the same command again to retry them." if undone else ""


def estimate(items: list[Prepared], target: Target, runs: int, done: set,
             output: int | None = None) -> dict:
    """What a run would cost. Makes no calls."""
    with target.applied():
        todo = [item for number in range(1, runs + 1) for item in items
                if (item.key, number) not in done]
        likely = [target.likely_cost(i.prompt, i.tier, output) for i in todo]
        worst = [target.worst_cost(i.prompt) for i in todo]
    return {"calls": len(todo), "likely_usd": sum(likely), "worst_usd": sum(worst),
            "worst_call_usd": max(worst, default=0.0), "per_call": likely,
            "fast": sum(1 for i in todo if i.tier == "fast"),
            "guess": output or _GUESSED_OUTPUT[target.effort]}

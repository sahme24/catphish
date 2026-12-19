"""Model versions on disk, what is live, and rollback.

    <root>/                      CATPHISH_LEARNING_DIR, default ~/catphish-data/learning
      inbox/                     new confirmed reports (data.py)
      archive/<run>/             inbox files after a run used them
      pool.jsonl                 every example learned so far
      versions/<kind>-NNNN/      model.json or state.json, and card.json (its numbers)
      current/<kind>.json        the live copy: point REPORTIT_BAYES_MODEL or
                                 REPORTIT_LOCAL_LLM_STATE here
      history.jsonl              every promotion and rollback
      runs/<run>.json and .md    what each weekly run did

Kinds: "bayes" (the word model) and "llm" (local model server few-shot state).
Every version stays on disk, so any earlier one can go live again. The root
may not be inside a git checkout: the models come from private mail and must
never land in the public repository.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

KINDS = ("bayes", "llm")
_FILE = {"bayes": "model.json", "llm": "state.json"}
MODES = ("capped", "full")


class RegistryError(RuntimeError):
    pass


def default_root() -> Path:
    return Path(os.environ.get("CATPHISH_LEARNING_DIR") or Path.home() / "catphish-data" / "learning")


def _inside_git(path: Path) -> bool:
    probe = path
    while not probe.exists():
        probe = probe.parent
    try:
        out = subprocess.run(["git", "-C", str(probe), "rev-parse", "--is-inside-work-tree"],
                             capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return out.returncode == 0 and out.stdout.strip() == "true"


def _write(path: Path, data: str) -> None:
    tmp = path.with_name("." + path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(data)
    tmp.chmod(0o600)
    tmp.replace(path)


class Registry:
    def __init__(self, root: Path | None = None):
        self.root = Path(root or default_root()).expanduser().resolve()
        if _inside_git(self.root):
            raise RegistryError(f"{self.root} is inside a git checkout; models from private "
                                "mail must live outside the repository")
        for sub in ("", "inbox/scam", "inbox/legit", "archive", "versions", "current", "runs"):
            (self.root / sub).mkdir(parents=True, exist_ok=True)
            (self.root / sub).chmod(0o700)

    # --- paths -------------------------------------------------------------
    @property
    def inbox(self) -> Path:
        return self.root / "inbox"

    @property
    def pool(self) -> Path:
        return self.root / "pool.jsonl"

    def live_path(self, kind: str) -> Path:
        return self.root / "current" / f"{kind}.json"

    # --- versions ----------------------------------------------------------
    def versions(self, kind: str) -> list[str]:
        return sorted(p.name for p in (self.root / "versions").glob(f"{kind}-*") if p.is_dir())

    def save(self, kind: str, payload: dict, card: dict) -> str:
        assert kind in KINDS
        existing = self.versions(kind)
        number = int(existing[-1].rsplit("-", 1)[1]) + 1 if existing else 1
        name = f"{kind}-{number:04d}"
        folder = self.root / "versions" / name
        folder.mkdir(mode=0o700)
        payload = {**payload, "version": payload.get("version", 1)}
        if kind == "llm":
            payload["version"] = name
        _write(folder / _FILE[kind], json.dumps(payload, ensure_ascii=False))
        _write(folder / "card.json", json.dumps({**card, "name": name}, indent=1, ensure_ascii=False))
        return name

    def load(self, name: str) -> tuple[dict, dict]:
        kind = name.split("-", 1)[0]
        folder = self.root / "versions" / name
        return (json.loads((folder / _FILE[kind]).read_text(encoding="utf-8")),
                json.loads((folder / "card.json").read_text(encoding="utf-8")))

    def update_card(self, name: str, **changes) -> None:
        folder = self.root / "versions" / name
        card = json.loads((folder / "card.json").read_text(encoding="utf-8"))
        card.update(changes)
        _write(folder / "card.json", json.dumps(card, indent=1, ensure_ascii=False))

    # --- what is live --------------------------------------------------------
    def history(self) -> list[dict]:
        path = self.root / "history.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def _stack(self, kind: str) -> list[tuple[str, str]]:
        """(version, mode) pairs that were live, oldest first. A promotion and a
        change of weight each push one entry, and a rollback takes the top
        one off, so a rollback also undoes an upgrade to full weight."""
        stack: list[tuple[str, str]] = []
        for event in self.history():
            if event["kind"] != kind:
                continue
            if event["action"] == "rollback":
                if stack:
                    stack.pop()
                if stack:   # the mode the rollback actually put live
                    stack[-1] = (stack[-1][0], event.get("mode") or "capped")
            else:
                stack.append((event["to"], event.get("mode") or "capped"))
        return stack

    def current(self, kind: str) -> str | None:
        stack = self._stack(kind)
        return stack[-1][0] if stack else None

    def current_mode(self, kind: str) -> str:
        stack = self._stack(kind)
        return stack[-1][1] if stack else "capped"

    def _log(self, event: dict) -> None:
        event = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), **event}
        with open(self.root / "history.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
        (self.root / "history.jsonl").chmod(0o600)

    def _publish(self, name: str, mode: str) -> None:
        """Copy (never move) a version to current/, atomically, so a scan
        reading the file sees the old or the new one, never half. The mode
        lives only in history and in this copy; version files never change."""
        kind = name.split("-", 1)[0]
        payload, _ = self.load(name)
        if kind == "llm":
            payload["mode"] = mode if mode in MODES else "capped"
        _write(self.live_path(kind), json.dumps(payload, ensure_ascii=False))

    def promote(self, name: str, reason: str, mode: str = "capped") -> None:
        """Make `name` live, in `mode` (llm only; the word model is always capped)."""
        kind = name.split("-", 1)[0]
        payload, _ = self.load(name)
        if kind == "bayes" and payload.get("tokenizer") not in (None, "threadline.normalize"):
            raise RegistryError(f"{name} was trained with the {payload.get('tokenizer')} words, not the "
                                "live scan's; it can be measured but not served")
        mode = mode if kind == "llm" and mode in MODES else "capped"
        before = self.current(kind)
        self._publish(name, mode)
        self._log({"kind": kind, "from": before, "to": name, "mode": mode, "action": "promote",
                   "reason": reason})

    def set_mode(self, kind: str, mode: str, reason: str) -> None:
        """Change the live version's weight. Its own history entry, so a
        rollback undoes it like any promotion."""
        if kind != "llm" or mode not in MODES:
            raise RegistryError(f"{kind} can't be set to {mode}")
        name = self.current(kind)
        if name is None:
            raise RegistryError(f"no {kind} version is live")
        if self.current_mode(kind) == mode:
            return
        self._publish(name, mode)
        self._log({"kind": kind, "from": name, "to": name, "mode": mode, "action": "mode",
                   "reason": reason})

    def rollback(self, kind: str, reason: str = "rollback") -> str:
        """Put back what was live before the last promotion or change of weight."""
        stack = self._stack(kind)
        if not stack:
            raise RegistryError(f"no {kind} version has been live yet")
        if len(stack) < 2:
            raise RegistryError(f"{stack[-1][0]} is the first live {kind} version; nothing to go back to")
        previous, mode = stack[-2]
        # Never more trust than now: a rollback can lower the weight, never
        # raise it (no full weight back after a demotion to capped).
        if stack[-1][1] != "full":
            mode = "capped"
        self._publish(previous, mode)
        self._log({"kind": kind, "from": stack[-1][0], "to": previous, "mode": mode, "action": "rollback",
                   "reason": reason})
        return previous

    def adopt(self, kind: str, path: Path, note: str) -> str:
        """Register a model made elsewhere (the first owner-mail model) as a
        version and make it live, so new versions have something to beat."""
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        if kind == "bayes":
            payload.setdefault("tokenizer", "threadline.normalize")
        name = self.save(kind, payload, {"adopted_from": str(path), "note": note})
        self.promote(name, f"adopted: {note}")
        return name

    def archive(self, run: str, files: list[Path]) -> None:
        target = self.root / "archive" / run
        target.mkdir(parents=True, exist_ok=True)
        target.chmod(0o700)
        for path in files:
            relative = path.relative_to(self.inbox)
            (target / relative.parent).mkdir(parents=True, exist_ok=True)
            shutil.move(str(path), str(target / relative))

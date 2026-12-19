"""Writes extension/content/clickfix-patterns.js from threadline/clickfix.py.

The extension's opt-in page guard reuses the server's "paste this command"
patterns. This keeps one source of truth: change a pattern in clickfix.py, then
run `python -c "from tools import clickfix_js; clickfix_js.write()"` and commit
both files. A test fails while the two differ.
"""

from __future__ import annotations

import json
from pathlib import Path

from threadline import clickfix as cf

ROOT = Path(__file__).resolve().parent.parent

OUT = ROOT / "extension" / "content" / "clickfix-patterns.js"

# The name in JS and the compiled pattern in clickfix.py.
PATTERNS = {
    # What the page put on the clipboard: a command that runs something.
    "stealth": cf._STEALTH,
    "remote": cf._REMOTE,
    "launcher": cf._ANY_LAUNCHER,
    # What the page tells the visitor to do with it.
    "open": cf._OPEN,
    "runBox": cf._RUN_BOX,
    "explorer": cf._EXPLORER,
    "paste": cf._PASTE,
    "keysOnly": cf._KEYS_ONLY,
    "winKey": cf._WIN_KEY,
    "enter": cf._ENTER,
    "human": cf._HUMAN,
    "check": cf._CHECK,
    "copied": cf._COPIED,
    "link": cf._LINK,
}


# Only for the page guard, which must stay silent on docs and install guides.
# It warns only when the copied command fetches or runs code from somewhere
# else, and the steps come with a fake-check reason.
_FETCH = r"(?:iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|\S*download(?:string|file))"
_RUNS = (r"(?:start\b|\.[\\/]|[\w.-]+\.(?:exe|bat|cmd|ps1|vbs|js|hta|msi|scr)\b|"
         r"(?:%\w+%|\$env:\w+)\\\S*\.(?:exe|bat|cmd|ps1|vbs|js|hta|msi|scr)\b|python3?\b|node\b|(?:ba|z)?sh\b|"
         r"powershell\b|cmd\b|msiexec\b|rundll32\b|regsvr32\b)")
_IP = r"\b\d{1,3}(?:\.\d{1,3}){3}\b"
GUARD = {
    # Fetches code and runs it, or runs it straight from another computer.
    "runsRemote": "|".join((
        r"\b(?:curl|wget)(?:\.exe)?\b[^|]{0,300}?(?:https?:|\\\\)[^|]{0,300}\| *(?:sudo +)?"
        r"(?:(?:ba|z|da)?sh|python3?|cmd|iex|invoke-expression|node|perl|ruby)\b",
        r"\b(?:ba|z)?sh +-c +\$ *(?:curl|wget)\b",
        rf"\b{_FETCH}\b[^|]{{0,300}}\| *(?:iex|invoke-expression)\b",
        rf"\b(?:iex|invoke-expression)\b.{{0,80}}?\b{_FETCH}\b",
        # Fetched into a variable and run later: $c = irm URL; iex $c
        rf"\b{_FETCH}\b.{{0,300}}?(?:https?:|\\\\|{_IP}).{{0,300}}?\b(?:iex|invoke-expression)\b",
        # [scriptblock]::Create((irm URL)) and | &(gal ?e?)
        rf"\bscriptblock ?::create\b.{{0,80}}?\b{_FETCH}\b",
        rf"\b{_FETCH}\b[^|]{{0,300}}\| *[&.] *(?:\$|gal\b|gcm\b|get-alias\b|get-command\b)",
        # finger user@host | cmd
        r"\bfinger(?:\.exe)? +\S+@\S+.{0,60}?\| *(?:cmd|powershell|pwsh|(?:ba|z)?sh)\b",
        r"\bmshta(?:\.exe)? +\S*(?:https?:|\\\\)",
        r"\bmshta(?:\.exe)? +(?:[\w-]+\.)+[a-z]{2,}(?::\d+)?/",
        r"\bcertutil(?:\.exe)?\b.{0,80}?-urlcache\b",
        r"\bmsiexec(?:\.exe)?\b.{0,60}?(?:https?:|\\\\)",
        r"\b(?:rundll32|regsvr32)(?:\.exe)?\b.{0,80}?(?:https?:|\\\\)",
        rf"\b(?:curl|wget|bitsadmin|certutil|{_FETCH})(?:\.exe)?\b[^;&|]{{0,300}}https?:[^;&|]{{0,300}}"
        rf"(?:&&?|;|\|\|) *{_RUNS}",
        r"(?:^|[\s&;|])\\\\[\w.-]+\\\S*\.(?:exe|bat|cmd|hta|scr|ps1|vbs|js|msi|lnk)\b",
    )),
    # Fetches something, for a command hidden in base64.
    "fetch": rf"\b(?:curl|wget|bitsadmin|certutil|{_FETCH})\b.{{0,300}}?(?:https?:|\\\\)",
    # Runs text decoded from base64.
    "decodes": r"\bpowershell(?:\.exe)?\b.{0,200}? -e(?:c|nc\w*)?\b|\bbase64 +(?:-d|--decode)\b|frombase64string",
    # FileFix steps that open File Explorer with Win + E and its address bar
    # with Ctrl + L, without naming the address bar.
    "explorerKeys": r"\bwin(?:dows)?(?: key| logo key| button)?[^a-z0-9]{0,6}(?:\+|and|plus)?[^a-z0-9]{0,6}e\b"
                    r".{0,120}?\b(?:c[tu]rl|control|strg)\b[^a-z0-9]{0,6}(?:\+|and|plus)?[^a-z0-9]{0,6}l\b",
    # Developer docs for a tool that has "CAPTCHA" or "human" in its name.
    "devDocs": r"\b(?:to install|installs?|installing) (?:the |our )?(?:cli|sdk|package|library|command-line tool)\b|"
               r"\b(?:cli|sdk|api) (?:docs|documentation|reference)\b|\btests? locally\b|"
               r"\bto your (?:site|website|app|project|form|login page)\b|\bin your project\b|\b(?:site|secret) ?key\b|"
               r"\b(?:turnstile|altcha|hcaptcha|recaptcha|friendly ?captcha|captcha) (?:widget|integration|api|sdk|"
               r"plugin|library|setup|server)\b",
    # Why a fake check says the visitor must run it.
    "fakeFix": "|".join((
        r"\bsomething went wrong\b", r"\ban? error (?:has )?occurred\b",
        r"\bfailed to (?:load|display|render|connect)\b",
        r"\b(?:browser|chrome|edge|firefox|driver|font|plugin|extension|player|software|system|windows) "
        r"(?:is |was )?(?:out of date|outdated|not installed|missing|not responding|blocked)\b",
        r"\b(?:update|fix|repair) (?:is )?required\b", r"\brequires? an? (?:update|fix)\b",
        r"\b(?:can't|cannot|couldn't|unable to) (?:join|view|open|display|load|play)\b",
        r"\bto (?:view|open|access|read) (?:this|the) (?:document|file|page|content|video)\b",
    )),
}


def data() -> dict:
    return {
        "patterns": {name: pattern.pattern for name, pattern in PATTERNS.items()},
        "guard": GUARD,
        "about": [pattern.pattern for pattern in cf._ABOUT],
        # The same clean-up as clickfix._plain: symbols to spaces or words.
        "plain": {chr(code): value for code, value in sorted(cf._PLAIN.items())},
        "invisible": [list(pair) for pair in cf._INVISIBLE],
        "longWord": cf._LONG_WORD.pattern,
        "around": cf._AROUND,
        "maxSteps": cf._MAX_STEPS,
        "maxPage": cf._MAX_PAGE,
        "install": cf._INSTALL.pattern,
        "installers": sorted(cf._INSTALLERS),
        "sharedSites": {host: list(paths) for host, paths in sorted(cf._SHARED_SITES.items())},
    }


def render() -> str:
    body = json.dumps(data(), indent=2, ensure_ascii=True)
    return (
        "// Generated by tools/clickfix_js.py from threadline/clickfix.py. Don't edit by hand:\n"
        "// change the Python patterns, run clickfix_js.write(), and commit both files.\n"
        f"globalThis.CatPhishClickFixData = {body};\n"
    )


def write() -> None:
    OUT.write_text(render(), encoding="utf-8")

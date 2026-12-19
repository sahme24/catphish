"""The "paste this command to prove you're human" trick, known as ClickFix.

A page or message shows a fake human check, browser update or error. The "fix"
is to open the Run box, Terminal, PowerShell or the File Explorer address bar,
paste something the page put on the clipboard, and press Enter. That runs the
scammer's command on the person's own computer.

No single word counts. Every result needs a step that opens one of those
places, plus something pasted or typed into it, plus a reason to distrust it:

    LIKELY  a human check or a ready-copied "fix" that needs a command, or a
            command built to hide itself. Nobody honest asks for these.
    MAYBE   the same steps in a message that could still be real IT help, such
            as "paste the code to fix it", or an installer from a site we don't
            know. Enough for "Be careful", never for "Likely scam" alone.
    NONE    everything else. Help that shows an ordinary command, installers of
            well-known projects, and articles that warn about the trick.

Commands are only ever matched as text. Nothing here runs, decodes or fetches
one, and no finding repeats one. Patterns only see a short stretch of text
around an "open this" step, so the time grows with the length of the text.
"""

from __future__ import annotations

import html
import json
import re

from .htmltext import short_codes
from .models import BAD, WARN, Finding
from .playbooks import COMMAND_MESSAGE, COMMAND_PAGE

NONE, MAYBE, LIKELY = "", "maybe", "likely"
_RANK = {NONE: 0, MAYBE: 1, LIKELY: 2}

_MAX_MESSAGE = 50_000
_MAX_PAGE = 300_000
_AROUND = 600           # characters read on each side of an "open this" step
_MAX_STEPS = 100        # stretches read in one text, so a flood of them ends


def _any(*parts: str) -> re.Pattern:
    return re.compile("|".join(parts))


# Quotes, brackets and key-cap symbols get in the way of "[Win] + [R]".
_PLAIN = str.maketrans({
    **dict.fromkeys("\"\u201c\u201d`[](){}<>*_\u2022\u00ae\u2122", " "),
    "\u2019": "'", "\u229e": " win ", "\u2318": " command ", "\u2013": "-", "\u2212": "-"})
# Letters that show nothing: soft hyphen, Mongolian vowel separator,
# zero-width spaces and joiners, direction marks, word joiner, the byte-order
# mark and tag letters. Dropped before anything is cut, so thousands of them
# can't push a command out of reach or split "i\u200bwr" in two.
_INVISIBLE = ((0xAD, 0xAD), (0x180E, 0x180E), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064),
              (0x2066, 0x2069), (0xFEFF, 0xFEFF), (0xE0000, 0xE007F))
_DROP_INVISIBLE = dict.fromkeys(code for start, end in _INVISIBLE for code in range(start, end + 1))
# A web address is kept longer, so a cut never hides where it really points.
_LONG_WORD = _any(r"((?!'?https?://)\S{60}|'?https?://\S{292})\S+")


def _plain(text: str, limit: int) -> str:
    # Cut twice, because some symbols turn into words. Invisible letters go
    # and runs of spaces are squashed first, so padding can't push the words
    # out of reach.
    text = " ".join(text[:limit * 64].translate(_DROP_INVISIBLE).split())[:limit].casefold().replace("windows (r)", "windows").replace("windows(r)", "windows")
    text = " ".join(text.translate(_PLAIN).split())[:limit]
    # An encoded command can be thousands of letters long and push the words
    # around it out of reach.
    return _LONG_WORD.sub(r"\1", text)


# Between two keys: "+", "and", "then press the", or the one or two stray
# letters and lines that reading a picture makes of a drawn key.
_PLUS = (r"[^a-z0-9]{0,12}(?:(?:and|then|plus|press|hit|tap|the|letter|key|button|und|[a-z0-9]{1,2})"
         r"[^a-z0-9]{1,6}){0,4}")
_WIN = r"(?:\bwin(?:dows?)?(?:[ -]?(?:logo|start))?(?:[ -]?(?:key|button|taste|icon))?|\bstart key)"
_SHELL = r"(?:powershell|terminal|command prompt|command line|cmd|run (?:box|dialogu?e?|window|prompt|command))"
_OPEN_VERB = (r"\b(?:open|launch|start|select|choose|pick|type|search for|bring up|go to|into|"
              r"ouvrez|ouvrir|abre|abra|abrir|\u00f6ffnen|apri|aprire)\b")
_RUN_KEYS = _WIN + _PLUS + r"\b[rx]\b"
_OPEN = _any(
    _RUN_KEYS,
    _OPEN_VERB + r"[^.!?]{0,40}?\b" + _SHELL + r"\b",
    r"\b(?:open|launch) (?:up )?(?:the )?(?:windows )?run(?= ?(?:[,.;:]|and\b|then\b|with\b|using\b|$))",
    # The address bar of File Explorer runs commands too.
    r"\bexplorer\b.{0,80}?\baddress bar\b", r"\baddress bar\b.{0,40}?\bexplorer\b")
_RUN_BOX = re.compile(_RUN_KEYS)
_EXPLORER = _any(r"\bexplorer\b.{0,80}?\baddress bar\b", r"\baddress bar\b.{0,40}?\bexplorer\b")

_PASTE = _any(
    r"\bpast(?:e|ing)\b",
    r"\b(?:c[tu][a-z1]{1,3}|control|strg|cmd|command)\b" + _PLUS + r"\bv[vy]?\b",
    r"\bright[ -]click\b.{0,30}?\b(?:window|terminal|powershell|console)\b",
    r"\b(?:collez|coller|pegue|pega|pegar|einf\u00fcgen|incolla|incollare|cole|colar)\b")
# The three keystrokes in a row, with nothing said about what gets pasted.
_KEYS_ONLY = re.compile(_RUN_KEYS + r".{0,60}?\b(?:press|hit|hold|then)\b.{0,12}?\bc[tu][a-z1]{1,3}\b" +
                        _PLUS + r"\bv[vy]?\b.{0,60}?\benter\b")
# A picture where the letter on the second key couldn't be read.
_WIN_KEY = re.compile(r"\b(?:press|hold|hit)\b.{0,15}?\bwin(?:dows)?[ -]?(?:key|button)\b")
_ENTER = _any(r"\b(?:enter|return|ok|entr\u00e9e|intro|invio|eingabe\w*)\b")

_HUMAN = _any(
    r"\bnot (?:an? )?(?:ro)?bots?\b", r"\b(?:ro)?bot or (?:a )?human\b",
    r"\b(?:you're|you are|are you|you were|as) (?:an? )?(?:human|(?:real )?person)\b",
    r"\bhuman (?:check|verification|or)\b", r"\brobot (?:check|verification|or)\b",
    r"\bverification (?:steps|window)\b", r"\bkeyboard verification\b",
    # Cut short by a picture or a trick, or followed by what a person is. "Verify
    # you are on the main branch" is ordinary help.
    r"\bverify (?:that )?you(?:'re| are)(?= ?(?:[.,:;!?]|$|not\b|(?:an? )?(?:real|human|person|genuine|"
    r"legit\w*)\b))",
    r"\b(?:humain|humano|umano|roboter|mensch)\b", r"\bun robot\b")

# Also written by people who build or describe sign-up pages, so it counts for
# less next to an ordinary command.
_CHECK = _any(
    r"captcha", r"\bverification (?:step|process|id)\b",
    r"\b(?:complete|finish|pass|for) (?:the |this |these |your |a )?(?:\w+ )?"
    r"(?:verification|security check)\b",
    r"\bverify (?:to |yourself|your (?:browser|connection))")

# Why a fake fix is needed. These are ordinary words, so on their own they only
# ever lead to MAYBE.
_PROBLEM = _any(
    r"\b(?:fix|repair|resolve|solve|solution|restore|errors?|problems?|issues?|fail(?:ed|ure)|"
    r"not responding|blocked|missing|out of date|outdated|not installed|can't|cannot|couldn't|"
    r"unable to|went wrong|updates?|certificate|drivers?|virus|infected|unusual|required|"
    r"low on (?:storage|space|memory))\b",
    r"\bto (?:view|open|access|read|play|watch|join|see|hear|download|continue|unlock)\b")

# The person is told something was copied, not what it says.
_COPIED = _any(
    r"\b(?:copied|copies) (?:it )?(?:for you|automatically)\b", r"\bautomatically copied\b",
    r"\b(?:already|been|was|is|now) (?:\w+ )?(?:copied|(?:in|on) (?:your|the) clipboard)\b",
    r"\bcopied to (?:your|the) clipboard\b")

# A command built so the person can't see what it does.
_STEALTH = _any(
    r"\bmshta(?:\.exe)? +\S*[.:/]",
    r"\bpowershell(?:\.exe)?\b.{0,200}? -w\w* +(?:h|hidden|1)\b",
    r"\bpowershell(?:\.exe)?\b.{0,200}? -e(?:c|nc\w*)? +[a-z0-9+/=]{4}",
    r"\bbase64 +(?:-d|--decode)\b.{0,40}?\| *(?:ba|z)?sh\b",
    r"\brundll32(?:\.exe)? +\S*\\\\", r"\bcmd(?:\.exe)? /c +start /min\b")
# A command that downloads something and runs it. Real installers do this too.
_FETCH = r"(?:iwr|irm|invoke-webrequest|invoke-restmethod|\S*downloadstring)"
_REMOTE = _any(
    r"\b(?:curl|wget)(?:\.exe)?\b[^|]{0,300}\| *(?:sudo +)?(?:(?:ba|z|da)?sh|python3?|cmd|iex|"
    r"invoke-expression)\b",
    r"\b(?:ba|z)?sh +-c +\$ *(?:curl|wget)\b[^|]{0,200}",
    rf"\b{_FETCH}\b[^|]{{0,300}}\| *(?:iex|invoke-expression)\b",
    rf"\b(?:iex|invoke-expression)\b.{{0,60}}?\b{_FETCH}\b.{{0,200}}",
    r"\b(?:curl|wget|certutil|bitsadmin)(?:\.exe)?\b[^|&;]{0,300}(?:&&?|;) *\S",
    r"\bmsiexec(?:\.exe)?\b.{0,60}?https?:\S{0,100}")
_LINK = re.compile(r"https?://([\w.-]{1,120})(/\S{0,120})?")
# The shape of an official one-line installer, as one whole command after
# _plain: one plain web address (no "@", "%", ".." or odd marks), fetched and
# handed to the shell, with nothing run before or after it. "curl URL | sh",
# "sh -c $(curl URL)", "irm URL | iex" and Chocolatey's own line.
_INSTALL_URL = (r"'?(?=https?://[^\s']{4,240}(?:'|\s|$))https?://[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,6}"
                r"(?:/(?!\.\.)[\w~+=.-]{0,80}){0,10}'?")
_CURL_FLAG = r"(?!-[a-z]*k\b|--insecure\b)-{1,2}[a-z][\w.-]{0,30}(?: +'?=https'?)?"
_SHELL_ARGS = r"(?: +(?:-{1,2}[a-z][\w.=-]{0,40}|-))*"
_FETCH_FLAG = r"(?: +-[a-z]{1,20})*"
_INSTALL = _any(
    r"(?<![\w./-])(?:"
    rf"(?:sudo +)?(?:curl|wget)(?:\.exe)?(?: +{_CURL_FLAG})* +{_INSTALL_URL}(?: +{_CURL_FLAG})* *\| *"
    rf"(?:sudo +(?:-e +)?)?(?:/usr)?(?:/bin/)?(?:(?:ba|z|da)?sh|python3?){_SHELL_ARGS}"
    rf"|(?:/usr)?(?:/bin/)?(?:ba|z)?sh +-c +\$ *(?:curl|wget)(?: +{_CURL_FLAG})* +{_INSTALL_URL}"
    rf"(?: +{_CURL_FLAG})*{_SHELL_ARGS}"
    r"|(?:powershell(?:\.exe)?(?: +-[a-z]{1,20}(?: +(?:bypass|unrestricted|remotesigned))?)* +-c(?:ommand)? +)?"
    r"(?:(?:irm|iwr|invoke-restmethod|invoke-webrequest)"
    rf"{_FETCH_FLAG} +{_INSTALL_URL}{_FETCH_FLAG} *\| *(?:iex|invoke-expression)"
    rf"|(?:iex|invoke-expression) +&? *(?:irm|iwr|invoke-restmethod|invoke-webrequest){_FETCH_FLAG} +{_INSTALL_URL}"
    rf"{_FETCH_FLAG})"
    r"|(?:set-executionpolicy +bypass +-scope +process +-force; *)?"
    r"(?:system\.net\.servicepointmanager +::securityprotocol *= *system\.net\.servicepointmanager +"
    r"::securityprotocol +-bor +3072; *)?"
    rf"(?:iex|invoke-expression) +new-object +(?:system\.)?net\.webclient +\.downloadstring +{_INSTALL_URL}"
    # Then nothing more of the command: an end, a space or a full stop, but no
    # ";", "&&", "|" or "$(" to run something else.
    r")(?=[.,!?]?(?:\s|$))(?![.,!?]?\s*[;&|<>$`])")
_INSTALLERS = frozenset({
    "brew.sh", "get.docker.com", "sh.rustup.rs", "get.scoop.sh", "scoop.sh", "bun.sh", "deno.land",
    "astral.sh", "chocolatey.org", "community.chocolatey.org", "install.python-poetry.org",
    "get.pnpm.io", "deb.nodesource.com", "rpm.nodesource.com", "get.sdkman.io", "starship.rs",
    "ollama.com", "tailscale.com", "fly.io", "cli.github.com", "ohmyposh.dev", "install.pi-hole.net",
    "christitus.com"})
_SHARED_SITES = {"raw.githubusercontent.com": ("/homebrew/", "/nvm-sh/", "/ohmyzsh/", "/pyenv/"),
                 "claude.ai": ("/install.",),
                 # Anyone at Microsoft can make an aka.ms link; only these install.
                 "aka.ms": ("/install-powershell.ps1", "/installazureclideb", "/installazurecli")}

# An ordinary command or a folder in plain sight, so the person isn't pasting
# blind.
_IN_SIGHT = _any(
    r"\b(?:ipconfig|sfc|chkdsk|dism|gpupdate|netsh|winget|brew|npm|npx|pnpm|yarn|pip3?|pipx|git|ssh|"
    r"ssh-keygen|python3?|docker|kubectl|apt|apt-get|sudo|cargo|choco|scoop|wmic|slmgr|mstsc|dxdiag|"
    r"msinfo32|msconfig|regedit|notepad|winver|ping|tracert|systeminfo|defaults|softwareupdate)\b",
    r"\b\w+\.(?:msc|cpl|py|sh|exe|ps1)\b", r"%\w{1,30}%", r"\\\\\w", r"\b[a-z]:\\",
    r"\b[a-z][\w.-]{1,30} --?[a-z]")

# Text that describes the trick instead of playing it. A scammer can write some
# of these words too, so one kind next to the steps only takes the edge off, and
# the whole text has to have two before the warning is dropped. Fake checks
# often say "do not close the page" or "protects against malware and attackers",
# so those don't count.
_ABOUT = (
    _any(r"\b(?:click|file)fix\b"),
    _any(r"\b(?:fake|false|bogus) (?:re)?(?:captcha|cloudflare|human|error|browser|update|verification|"
         r"check|page|website)"),
    _any(r"\b(?:never|don't|do not|should not|shouldn't|won't) (?:ever |need to )?(?:paste|run|follow|"
         r"do (?:it|this|that)|fall for|ask(?! for)|press win\w*)\b", r"\b(?:no|never) (?:real|genuine) \w+",
         r"(?<!not )(?<!n't )\bclose (?:it|the page|the tab)\b(?! (?:until|before|during|while)\b)"),
    _any(r"\b(?:scammers?|crooks|victims?|threat actors?|infostealers?|social engineering|it's a scam|"
         r"scam alert|security awareness|researchers)\b", r"\binstalls? (?:malware|a virus)\b"),
    _any(r"\b(?:if|when|any|a|some) (?:websites?|sites?|pages?|pop-?ups?|captchas?|robot checks?) (?:that |which )?"
         r"(?:tells?|told|asks?|asked|says?|said|instructs?|instructed) (?:you|them|visitors|people|users|victims|press)\b",
         r"\b(?:websites?|sites?|pages?|pop-?ups?|captchas?) (?:that|which) (?:tells?|told|asks?|asked|says?|said|"
         r"instructs?|instructed) (?:you|them|visitors|people|users|victims)\b"),
)


def stronger(one, other) -> str:
    """The stronger of two levels. Anything that isn't a level counts as NONE."""
    one, other = (x if isinstance(x, str) and x in _RANK else NONE for x in (one, other))
    return other if _RANK[other] > _RANK[one] else one


def _trusted_link(command: str) -> bool:
    """One link, to an official installer."""
    links = _LINK.findall(command)
    return len(links) == 1 and all(
        host in _INSTALLERS or path.startswith(_SHARED_SITES.get(host, ()))
        for host, path in links)


def _known_installer(command: str) -> bool:
    """The whole command is one official installer and nothing else."""
    return bool(_INSTALL.fullmatch(command.strip())) and _trusted_link(command)


def _unknown_remote(text: str) -> bool:
    """A command in `text` that fetches and runs code, other than an official
    installer standing on its own."""
    spans = [m.span() for m in _INSTALL.finditer(text) if _trusted_link(m.group())]
    pos = 0
    while (remote := _REMOTE.search(text, pos)):
        if not any(start <= remote.start() < end for start, end in spans):
            return True
        pos = remote.start() + 1
    return False


def _judge(text: str, whole: str) -> str:
    """The level for `text`, one stretch of `whole` with an "open this" step."""
    paste = _PASTE.search(text)
    enter = _ENTER.search(text)
    if not (paste or enter):
        return NONE
    human = _HUMAN.search(text)
    check = human or _CHECK.search(text)
    remote = _REMOTE.search(text)
    unknown = bool(remote) and _unknown_remote(text)
    # Nobody pastes "npm install" into the Run box, so there it proves nothing.
    in_sight = not unknown and _IN_SIGHT.search(text) and not _RUN_BOX.search(text)
    if _STEALTH.search(text) or (check and (unknown or (paste and not in_sight))):
        level = LIKELY
    elif paste and _COPIED.search(text) and _PROBLEM.search(text) and not _EXPLORER.search(text):
        level = LIKELY
    elif human or unknown:
        level = MAYBE
    elif paste and not remote and not _IN_SIGHT.search(text) and (
            check or _PROBLEM.search(text) or _COPIED.search(text)):
        level = MAYBE
    elif _KEYS_ONLY.search(text) and not _IN_SIGHT.search(text):
        # The weakest reason, so any word of warning settles it.
        return NONE if any(kind.search(text) for kind in _ABOUT) else MAYBE
    else:
        return NONE
    if not any(kind.search(text) for kind in _ABOUT):
        return level
    return NONE if sum(1 for kind in _ABOUT if kind.search(whole)) >= 2 else MAYBE


def _strongest(levels) -> str:
    return max(levels, key=_RANK.__getitem__, default=NONE)


def assess(text: str) -> str:
    """How much `text` looks like the trick: LIKELY, MAYBE or NONE."""
    return _assess(_plain(text, _MAX_MESSAGE))


def _assess(plain: str) -> str:
    worst, read_to, left = NONE, -_AROUND, _MAX_STEPS
    for step in _OPEN.finditer(plain):
        # The stretch around the last step already covered this one.
        if step.start() < read_to + _AROUND // 2:
            continue
        read_to = step.start()
        near = plain[max(0, read_to - _AROUND):step.end() + _AROUND]
        worst = _strongest((worst, _judge(near, plain)))
        left -= 1
        if worst == LIKELY or not left:
            break
    if worst == NONE and (key := _WIN_KEY.search(plain)):
        # No real human check needs the Windows key, whatever comes after it.
        near = plain[max(0, key.start() - _AROUND):key.end() + _AROUND]
        if _HUMAN.search(near) and not any(kind.search(plain) for kind in _ABOUT):
            return MAYBE
    return worst


# --- Pages -------------------------------------------------------------------

# Ways a page's code fills the clipboard.
_COPIES = re.compile(r"clipboard\s*\.\s*write|execcommand\(\s*['\"]copy|data-clipboard-text|clipboarddata")
# "Open PowerShell" names a program. Only its name with something to run counts.
_ANY_LAUNCHER = _any(r"\b(?:mshta|msiexec|rundll32|certutil|bitsadmin)\b", r"\bcmd(?:\.exe)? /c\b",
                     r"\bpowershell(?:\.exe)? +['\"]?(?:-\w|iwr|irm|iex|invoke|start|\$)",
                     r"\b(?:curl|wget)\b[^|]{0,300}\| *(?:ba|z)?sh\b", r"\bbase64 +(?:-d|--decode)\b")
_MAX_TAG = 2000


def _all_text(markup: str) -> str:
    """Everything between the tags, shown or not, code included. A page often
    keeps the steps hidden, or inside its code, until someone clicks."""
    out, position = [], 0
    while (end := markup.find(">", position)) >= 0:
        start = markup.find("<", max(position, end - _MAX_TAG), end)
        out += (markup[position:start if start >= 0 else end], " ")
        position = end + 1
    out.append(markup[position:])
    return html.unescape(short_codes("".join(out)))


def assess_page(shown: str, markup: str = "", copied: bool = False, copied_command: bool = False) -> str:
    """The level for a page. `shown` is the text a visitor sees and `markup` its
    HTML. `copied` says the page tried to fill the clipboard while it was open,
    and `copied_command` that what it copied looked like a command.

    The clipboard is only supporting evidence. Install guides have copy buttons
    too, but they show the command they copy."""
    plain = _plain(shown, _MAX_PAGE)
    level = _assess(plain)
    if level == LIKELY:
        return level
    markup = markup[:_MAX_PAGE]
    lowered = markup.lower()
    copies = copied or bool(_COPIES.search(lowered))
    secret = not _ANY_LAUNCHER.search(plain) and (
        copied_command or (copies and bool(_ANY_LAUNCHER.search(lowered))))
    if secret and _told_to_paste(plain):
        # One article about the trick can quote a command in its code.
        return MAYBE if any(kind.search(plain) for kind in _ABOUT[:2]) else LIKELY
    if markup:
        waiting = _assess(_plain(_all_text(markup), _MAX_PAGE))
        if waiting == LIKELY and not secret:
            waiting = MAYBE
        level = _strongest((level, waiting))
    return level


def _told_to_paste(plain: str) -> bool:
    step = _OPEN.search(plain)
    return bool(step and _PASTE.search(plain, max(0, step.start() - _AROUND), step.end() + _AROUND))


def watch_script(mark: str) -> str:
    """JavaScript that notes when a page fills the clipboard by itself.

    It says `mark` and 1 or 0 (does it look like a command) on the console and
    nothing else: the copied text never leaves the page, and nothing is put on
    the real clipboard. The page is told the copy worked, as in any browser."""
    return """(() => {
  const say = console.debug.bind(console), mark = %s;
  const command = /\\b(mshta|powershell|msiexec|rundll32|certutil|bitsadmin)\\b|\\bcmd(\\.exe)? \\/c\\b|\\b(curl|wget|base64)\\b[^|]{0,300}\\| *(ba|z)?sh\\b/i;
  let left = 5;
  const note = text => {
    if (left-- > 0) say(mark + (command.test(String(text).slice(0, 4000)) ? "1" : "0"));
  };
  const wrap = (owner, name, apply) => {
    try { owner[name] = new Proxy(owner[name], {apply}); } catch (e) {}
  };
  if (window.Clipboard) {
    wrap(Clipboard.prototype, "writeText", (f, self, args) => { note(args[0]); return Promise.resolve(); });
    wrap(Clipboard.prototype, "write", (f, self, args) => {
      Promise.resolve().then(() => args[0][0].getType("text/plain")).then(b => b.text())
        .then(note, () => note(""));
      return Promise.resolve();
    });
  }
  wrap(Document.prototype, "execCommand", (f, self, args) => {
    if (String(args[0]).toLowerCase() !== "copy") return Reflect.apply(f, self, args);
    const field = document.activeElement;
    note(field && typeof field.value === "string" ? field.value : getSelection());
    return true;
  });
})();
""" % json.dumps(mark)


# --- Findings ----------------------------------------------------------------

_DONT = ("Real human checks, updates and support never need that. Don't paste it. If you already "
         "did, disconnect from the internet and have the device checked.")
_WEIGHT = {LIKELY: (BAD, 50), MAYBE: (WARN, 20)}


def message_finding(text: str, category: str = "content") -> Finding | None:
    """A finding for a message, or for the words read from a picture."""
    level = assess(text)
    if level == NONE:
        return None
    severity, weight = _WEIGHT[level]
    detail = ("It tells you to open a window that runs commands and paste something into it, which "
              "can hand your computer to a scammer. " + _DONT) if level == LIKELY else (
        "It asks you to open a window that runs commands and put something in it. IT staff do ask "
        "for this, and so do scammers. Check with someone you know before you run it.")
    return Finding(severity, COMMAND_MESSAGE, detail, weight=weight, category=category)


def page_finding(level, site: str, url: str) -> Finding | None:
    """A finding for an opened page. `level` comes from the browser worker, so
    anything but a known level counts as nothing."""
    if level not in (MAYBE, LIKELY):
        return None
    severity, weight = _WEIGHT[level]
    detail = f"Opened {url} in a sandbox. The page on {site} tells visitors to open a window that " \
        "runs commands and paste something into it. " + (_DONT if level == LIKELY else
        "Some real install guides do this too. Don't run it unless you know the project.")
    return Finding(severity, COMMAND_PAGE, detail, weight=weight, category="sandbox")

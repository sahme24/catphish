// The opt-in "paste this command" page guard. It runs only while the setting is
// on, and everything happens on this device: it never sends page text, the
// copied text or the address to CatPhish, and it never touches the clipboard.
//
// clickfix-hook.js (in the page's own world) reports text the page itself puts
// on the clipboard, over a private port. This script warns only when all are
// true:
//   1. the copied text fetches or runs code from somewhere else (iwr | iex,
//      mshta http, curl | sh, certutil -urlcache, msiexec /i http, a remote
//      rundll32, or base64 that decodes to one of those),
//   2. the page, or its top frame, tells the visitor to paste it into the Run
//      box, Terminal, PowerShell or the File Explorer address bar, and
//   3. those steps come with a fake-check reason: "verify you are human", a
//      CAPTCHA, "I'm not a robot", or a fake error, fix or update.
// Local commands and docs never warn. A command the page shows in plain sight
// excuses a fix-an-error page (real fix guides show what they copy), never a
// "verify you are human" or CAPTCHA page: no real human check needs a command.
// Text that is see-through, tiny or off screen doesn't count as shown. Patterns come
// from clickfix-patterns.js, generated from threadline/clickfix.py.

(() => {
  const DATA = globalThis.CatPhishClickFixData;
  if (!DATA || globalThis.CatPhishClickFix) return;

  const regex = source => new RegExp(source);
  const P = Object.fromEntries(Object.entries(DATA.patterns).map(([name, source]) => [name, regex(source)]));
  const G = Object.fromEntries(Object.entries(DATA.guard).map(([name, source]) => [name, regex(source)]));
  const ABOUT = DATA.about.map(regex);
  const LONG_WORD = new RegExp(DATA.longWord, "g");
  const LINKS = new RegExp(DATA.patterns.link, "g");
  const STEPS = new RegExp(`${DATA.patterns.open}|${DATA.guard.explorerKeys}`, "g");
  const BASE64 = /[A-Za-z0-9+/]{16,}={0,2}/g;
  const INSTALLERS = new Set(DATA.installers);
  const INSTALL = new RegExp(`^(?:${DATA.install})$`);
  const MAX_COPIED = 4000;

  // The same clean-up as clickfix._plain.
  function plain(text, limit) {
    let out = String(text ?? "").slice(0, limit).toLowerCase()
      .replaceAll("windows (r)", "windows").replaceAll("windows(r)", "windows");
    out = Array.from(out, ch => DATA.plain[ch] ?? ch).join("");
    out = out.split(/\s+/).filter(Boolean).join(" ").slice(0, limit);
    return out.replace(LONG_WORD, "$1");
  }

  // The whole command is one official installer and nothing else, as in
  // clickfix._known_installer.
  function knownInstaller(command) {
    command = command.trim();
    const links = [...command.matchAll(LINKS)];
    return INSTALL.test(command) && links.length === 1 && links.every(([, host, path = ""]) =>
      INSTALLERS.has(host) || (DATA.sharedSites[host] || []).some(start => path.startsWith(start)));
  }

  // Text hidden in base64, as PowerShell (UTF-16) or as plain bytes.
  function decoded(raw) {
    const out = [];
    for (const [token] of raw.matchAll(BASE64)) {
      if (out.length >= 5) break;
      try {
        const bytes = atob(token.length % 4 ? token + "=".repeat(4 - (token.length % 4)) : token);
        const wide = bytes.length > 3 && bytes[1] === "\0" && bytes[3] === "\0";
        let text = "";
        for (let i = 0; i < bytes.length; i += wide ? 2 : 1) {
          text += String.fromCharCode(bytes.charCodeAt(i) | (wide ? bytes.charCodeAt(i + 1) << 8 : 0));
        }
        if (/^[\x09\x0a\x0d\x20-\x7e]+$/.test(text)) out.push(text);
      } catch {
        // Not base64 after all.
      }
    }
    return out;
  }

  // Does the copied text fetch or run code from somewhere else?
  function runsRemote(raw) {
    // Backticks and carets are PowerShell's and cmd's escapes: i`wr, p^owershell.
    const text = String(raw ?? "").slice(0, MAX_COPIED).replace(/[`^]/g, "");
    const command = plain(text, MAX_COPIED);
    if (G.runsRemote.test(command)) return true;
    if (!G.decodes.test(command)) return false;
    return decoded(text).some(inner => {
      const clean = plain(inner, MAX_COPIED);
      return G.runsRemote.test(clean) || G.fetch.test(clean);
    });
  }

  // Docs show the command they copy. A fake check hides it.
  function isShown(command, page) {
    const start = command.slice(0, 48).trim();
    return start.length >= 8 && page.includes(start);
  }

  // Why the page earns a warning, or "" for none. `copied` is what the page put
  // on the clipboard, `pageText` the text of the page and its top frame, and
  // `shownText` the part of it a person can actually see (all of it if left out).
  function judge(copied, pageText, shownText = pageText) {
    if (!runsRemote(copied)) return "";
    const command = plain(copied, MAX_COPIED);
    if (knownInstaller(command)) return "";
    return verdict(plain(pageText, DATA.maxPage), isShown(command, plain(shownText, DATA.maxPage)));
  }

  // The same, for a page already cleaned up by plain(). `shown` is whether
  // every command the page copied is in plain sight.
  function verdict(page, shown) {
    // An article about the trick quotes the steps and the command.
    if (ABOUT.filter(kind => kind.test(page)).length >= 2) return "";
    let readTo = -DATA.around, left = DATA.maxSteps;
    const near = (index, length) => page.slice(Math.max(0, index - DATA.around), index + length + DATA.around);
    for (const step of page.matchAll(STEPS)) {
      if (step.index < readTo + DATA.around / 2) continue;
      readTo = step.index;
      const around = near(step.index, step[0].length);
      const paste = P.paste.test(around), enter = P.enter.test(around);
      const human = P.human.test(around) || P.check.test(around);
      // A shown command only excuses a fix-an-error page.
      const reason = human || (!shown && G.fakeFix.test(around));
      if (reason && (paste || enter)) {
        const runBox = P.runBox.test(around) || P.explorer.test(around) || P.keysOnly.test(around)
          || G.explorerKeys.test(around);
        if (runBox) return "run-box";
        // Docs for a tool with "CAPTCHA" in its name say "open Terminal" too.
        if (paste && enter && !G.devDocs.test(around)) return "terminal";
      }
      if (!--left) break;
    }
    // A picture of the keys whose letter couldn't be read.
    const key = page.match(P.winKey);
    if (key && !shown && P.human.test(near(key.index, key[0].length))) return "human-check";
    return "";
  }

  globalThis.CatPhishClickFix = { plain, judge, runsRemote, knownInstaller };

  const ext = globalThis.chrome;
  if (typeof document === "undefined" || !ext?.runtime?.id) return;

  // --- In the browser --------------------------------------------------------

  const OFFER = "catphish-guard-port", ASK = "catphish-guard-ask";
  const DELAYS = [0, 500, 1500, 4000];   // the steps often appear after the copy
  const isTop = window === window.top;
  let warned = false;

  function pageText() {
    const root = document.body || document.documentElement;
    return root ? String(root.innerText ?? root.textContent ?? "").slice(0, DATA.maxPage) : "";
  }

  // The text a person can see: not see-through, not tiny, not off screen.
  // Only read after the page copied a command that runs remote code.
  function shownText() {
    const root = document.body || document.documentElement;
    if (!root) return "";
    const out = [], seen = new Map();
    const width = Math.max(document.documentElement.scrollWidth, innerWidth);
    const height = Math.max(document.documentElement.scrollHeight, innerHeight);
    const visible = element => {
      if (seen.has(element)) return seen.get(element);
      let ok = true;
      const style = getComputedStyle(element);
      if (style.visibility !== "visible" || style.display === "none" || Number(style.opacity) < 0.1
        || parseFloat(style.fontSize) < 6 || style.clipPath.includes("inset(50%")) ok = false;
      if (ok) {
        const box = element.getBoundingClientRect();
        const left = box.left + scrollX, top = box.top + scrollY;
        if (box.width < 2 || box.height < 2 || left + box.width <= 0 || top + box.height <= 0
          || left >= width || top >= height) ok = false;
      }
      if (ok && element.parentElement && element !== root) ok = visible(element.parentElement);
      seen.set(element, ok);
      return ok;
    };
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    let size = 0, count = 0;
    while (walker.nextNode() && size < DATA.maxPage && count++ < 20000) {
      const node = walker.currentNode;
      if (!node.data.trim() || !node.parentElement || !visible(node.parentElement)) continue;
      out.push(node.data);
      size += node.data.length;
    }
    return out.join(" ");
  }

  // Every remote command the page copied, by the frame text that came with it
  // ("" for this frame). All of them are judged together, so commands copied
  // before the real one (on load, say) can't use anything up or push it out.
  // A page that copies more than the lists hold is judged as hiding them.
  const groups = new Map();
  let overflow = false;
  function add(copied, frame) {
    const command = plain(copied, MAX_COPIED);
    let set = groups.get(frame);
    if (set) {
      groups.delete(frame);
    } else {
      if (groups.size >= 20) {
        overflow = true;
        groups.delete([...groups.keys()].find(key => key !== ""));
      }
      set = new Set();
    }
    groups.set(frame, set);
    if (set.size >= 1000) overflow = true;
    else set.add(command);
    schedule();
  }

  function check() {
    const page = pageText(), shown = shownText();
    for (const [frame, set] of groups) {
      const all = plain(`${page}\n${frame}`, DATA.maxPage);
      const seen = plain(`${shown}\n${frame}`, DATA.maxPage);
      const hidden = overflow || [...set].some(command => !isShown(command, seen));
      if (verdict(all, !hidden)) return true;
    }
    return false;
  }

  // Checks again a few times after the latest copy (the steps often appear
  // after it), at most once every 250 ms however often the page copies.
  let marks = [], timer = 0, lastRun = -Infinity;
  function schedule() {
    const now = performance.now();
    marks = DELAYS.map(delay => now + delay);
    clearTimeout(timer);
    timer = setTimeout(run, Math.max(0, lastRun + 250 - now));
  }
  function run() {
    timer = 0;
    if (warned) return;
    const now = lastRun = performance.now();
    marks = marks.filter(mark => mark > now);
    if (check()) {
      warned = true;
      // The worker shows the warning on CatPhish's own page, out of the
      // page's reach, unless the person trusts this site.
      ext.runtime.sendMessage({ type: "CLICKFIX_WARN" }).catch(() => {});
      return;
    }
    if (marks.length) timer = setTimeout(run, Math.max(250, marks[0] - now));
  }

  // A frame hands each new command to its top frame, and the latest one again
  // a little later with the frame's text as it is then.
  const sent = new Set();
  let resend = 0, last = "";
  const send = copied => ext.runtime.sendMessage({ type: "CLICKFIX_COPIED", copied, frameText: pageText() })
    .catch(() => {});
  function forward(copied) {
    if (!sent.has(copied)) {
      if (sent.size >= 1000) sent.clear();
      sent.add(copied);
      send(copied);
    }
    last = copied;
    clearTimeout(resend);
    resend = setTimeout(() => send(last), 1500);
  }

  // Known installers and anything that isn't a remote command are dropped.
  function copiedText(copied) {
    if (typeof copied !== "string" || !copied) return;
    copied = copied.slice(0, MAX_COPIED);
    if (!runsRemote(copied) || knownInstaller(plain(copied, MAX_COPIED))) return;
    if (isTop) add(copied, "");
    else forward(copied);
  }

  // Take the port clickfix-hook.js offers. Both scripts run before the page's
  // own code, so the page can't see or answer this.
  const take = event => {
    const port = event.ports?.[0];
    if (!port) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    document.removeEventListener(OFFER, take, true);
    port.onmessage = message => copiedText(message.data);
  };
  document.addEventListener(OFFER, take, true);
  document.dispatchEvent(new Event(ASK));

  if (isTop) {
    ext.runtime.onMessage.addListener(message => {
      if (message?.type === "CLICKFIX_CHECK" && typeof message.copied === "string") {
        const copied = message.copied.slice(0, MAX_COPIED);
        if (runsRemote(copied) && !knownInstaller(plain(copied, MAX_COPIED))) {
          add(copied, String(message.frameText || "").slice(0, DATA.maxPage));
        }
      }
    });
  }
})();

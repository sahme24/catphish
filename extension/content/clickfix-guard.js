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
// A command the page shows, local commands and docs never warn. Patterns come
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
  const STEPS = new RegExp(DATA.patterns.open, "g");
  const BASE64 = /[A-Za-z0-9+/]{16,}={0,2}/g;
  const INSTALLERS = new Set(DATA.installers);
  const MAX_COPIED = 4000;

  // The same clean-up as clickfix._plain.
  function plain(text, limit) {
    let out = String(text ?? "").slice(0, limit).toLowerCase()
      .replaceAll("windows (r)", "windows").replaceAll("windows(r)", "windows");
    out = Array.from(out, ch => DATA.plain[ch] ?? ch).join("");
    out = out.split(/\s+/).filter(Boolean).join(" ").slice(0, limit);
    return out.replace(LONG_WORD, "$1");
  }

  function knownInstaller(command) {
    const links = [...command.matchAll(LINKS)];
    return links.length > 0 && links.every(([, host, path = ""]) =>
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
    const text = String(raw ?? "").slice(0, MAX_COPIED);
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
  // on the clipboard, `pageText` the text of the page and its top frame.
  function judge(copied, pageText) {
    if (!runsRemote(copied)) return "";
    const command = plain(copied, MAX_COPIED);
    const page = plain(pageText, DATA.maxPage);
    if (isShown(command, page) || knownInstaller(command)) return "";
    // An article about the trick quotes the steps and the command.
    if (ABOUT.filter(kind => kind.test(page)).length >= 2) return "";
    let readTo = -DATA.around, left = DATA.maxSteps;
    const near = (index, length) => page.slice(Math.max(0, index - DATA.around), index + length + DATA.around);
    for (const step of page.matchAll(STEPS)) {
      if (step.index < readTo + DATA.around / 2) continue;
      readTo = step.index;
      const around = near(step.index, step[0].length);
      const paste = P.paste.test(around), enter = P.enter.test(around);
      const reason = P.human.test(around) || P.check.test(around) || G.fakeFix.test(around);
      if (reason && (paste || enter)) {
        if (P.runBox.test(around) || P.explorer.test(around) || P.keysOnly.test(around)) return "run-box";
        if (paste && enter) return "terminal";
      }
      if (!--left) break;
    }
    // A picture of the keys whose letter couldn't be read.
    const key = page.match(P.winKey);
    if (key && P.human.test(near(key.index, key[0].length))) return "human-check";
    return "";
  }

  globalThis.CatPhishClickFix = { plain, judge, runsRemote };

  const ext = globalThis.chrome;
  if (typeof document === "undefined" || !ext?.runtime?.id) return;

  // --- In the browser --------------------------------------------------------

  const OFFER = "catphish-guard-port", ASK = "catphish-guard-ask";
  const DELAYS = [0, 500, 1500, 4000];   // the steps often appear after the copy
  const isTop = window === window.top;
  let reports = 0, warned = false;

  function pageText() {
    const root = document.body || document.documentElement;
    return root ? String(root.innerText ?? root.textContent ?? "").slice(0, DATA.maxPage) : "";
  }

  function consider(copied, frameText) {
    for (const delay of DELAYS) {
      setTimeout(() => {
        if (warned || !judge(copied, `${pageText()}\n${frameText || ""}`)) return;
        warned = true;
        // The worker shows the warning on CatPhish's own page, out of the
        // page's reach, unless the person trusts this site.
        ext.runtime.sendMessage({ type: "CLICKFIX_WARN" }).catch(() => {});
      }, delay);
    }
  }

  function copiedText(copied) {
    if (typeof copied !== "string" || !copied || reports >= 5 || !runsRemote(copied)) return;
    reports++;
    copied = copied.slice(0, MAX_COPIED);
    if (isTop) {
      consider(copied, "");
      return;
    }
    const send = () => ext.runtime.sendMessage({ type: "CLICKFIX_COPIED", copied, frameText: pageText() })
      .catch(() => {});
    send();
    setTimeout(send, 1500);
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
      if (message?.type === "CLICKFIX_CHECK" && typeof message.copied === "string" && runsRemote(message.copied)) {
        consider(message.copied.slice(0, MAX_COPIED), String(message.frameText || "").slice(0, DATA.maxPage));
      }
    });
  }
})();

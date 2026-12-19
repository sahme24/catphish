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
  const COPY_LIMIT = 200000;   // what the hook sends; anything longer is hiding something
  // Letters that show nothing (zero-width spaces, joiners, soft hyphens, tag
  // letters), dropped before anything is cut, as clickfix._plain does.
  const INVISIBLE = new RegExp(`[${DATA.invisible.map(([from, to]) =>
    `\\u{${from.toString(16)}}-\\u{${to.toString(16)}}`).join("")}]`, "gu");

  // The same clean-up as clickfix._plain.
  function plain(text, limit) {
    // Runs of spaces first, so padding can't push the words out of reach.
    let out = squash(String(text ?? "").slice(0, limit * 64).replace(INVISIBLE, "")).slice(0, limit).toLowerCase()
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

  function squash(text) {
    return text.split(/\s+/).filter(Boolean).join(" ");
  }

  // Copied text with its runs of spaces squashed, and whether it is too long
  // to be a command a person could check: then it counts as hidden.
  function tidy(raw) {
    const text = String(raw ?? "");
    const out = squash(text.slice(0, COPY_LIMIT).replace(INVISIBLE, ""));
    return { text: out, long: text.length > COPY_LIMIT || out.length > MAX_COPIED };
  }

  // Does the copied text fetch or run code from somewhere else?
  function runsRemote(raw) {
    const { text: squashed, long } = tidy(raw);
    // Backticks and carets are PowerShell's and cmd's escapes: i`wr, p^owershell.
    const text = squashed.replace(/[`^]/g, "");
    const command = plain(text, long ? COPY_LIMIT : MAX_COPIED);
    if (G.runsRemote.test(command)) return true;
    if (!G.decodes.test(command)) return false;
    return decoded(text).some(inner => {
      const clean = plain(inner, COPY_LIMIT);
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
    const command = remoteCopy(copied);
    if (command === null) return "";
    const seen = plain(shownText, DATA.maxPage);
    return verdict(plain(pageText, DATA.maxPage), isShown(command, seen), seen);
  }

  // The copied text as a command to judge, or null when it isn't a remote
  // command (or is an official installer on its own). Text too long to check
  // comes back as "", which never counts as shown.
  function remoteCopy(copied) {
    const { text, long } = tidy(copied);
    if (!runsRemote(copied) && String(copied ?? "").length <= COPY_LIMIT) return null;
    if (long) return "";
    const command = plain(text, MAX_COPIED);
    return knownInstaller(command) ? null : command;
  }

  // The same, for a page already cleaned up by plain(). `shown` is whether
  // every command the page copied is in plain sight, and `seen` the text a
  // person can see.
  function verdict(page, shown, seen = page) {
    // An article about the trick quotes the steps and the command. Only words
    // a person can see count: a hidden "ClickFix guide" is no article.
    if (ABOUT.filter(kind => kind.test(seen)).length >= 2) return "";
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
    return root ? String(root.innerText ?? root.textContent ?? "").slice(0, DATA.maxPage * 8) : "";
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
  function add(command, frame, frameShown = frame) {
    let group = groups.get(frame);
    if (group) {
      groups.delete(frame);
    } else {
      if (groups.size >= 20) {
        overflow = true;
        groups.delete([...groups.keys()].find(key => key !== ""));
      }
      group = { set: new Set(), shown: "" };
    }
    group.shown = frameShown;
    groups.set(frame, group);
    if (group.set.size >= 1000) overflow = true;
    else group.set.add(command);
    watchUntil = performance.now() + WATCH;
    pokeGap = 1000;
    framesDirty = true;
    watch();
    schedule();
  }

  // For a while after a remote command is copied, check again whenever the
  // page changes, a frame loads or the person comes back to the tab: the
  // steps can appear long after the copy. The first re-check waits a second
  // and the rest two, so a busy page costs little and late steps are still
  // caught within about two seconds. They run when the browser is idle, or
  // within half a second. Leaving the window or the tab (Win + R takes the
  // focus before the paste) checks at once.
  const WATCH = 120000;
  let watchUntil = 0, poked = 0, pokeGap = 1000, observer = null, framesDirty = true;
  const idle = globalThis.requestIdleCallback
    ? callback => requestIdleCallback(callback, { timeout: 400 }) : callback => setTimeout(callback, 0);
  const poke = () => {
    if (warned || performance.now() > watchUntil) {
      unwatch();
      return;
    }
    if (poked) return;
    poked = setTimeout(() => idle(() => {
      poked = 0;
      pokeGap = 2000;
      schedule(0, [0]);
    }), pokeGap);
  };
  const FRAMES = new Set(["IFRAME", "FRAME", "OBJECT", "EMBED"]);
  const changed = records => {
    for (const record of records) {
      if (record.type === "attributes" ? FRAMES.has(record.target.nodeName)
        : [...record.addedNodes].some(node => FRAMES.has(node.nodeName) || node.querySelector?.("iframe, frame"))) {
        framesDirty = true;
        break;
      }
    }
    poke();
  };
  const loaded = event => {
    if (FRAMES.has(event.target?.nodeName)) framesDirty = true;
    poke();
  };
  const checkNow = () => {
    if (!warned && performance.now() <= watchUntil) schedule(0, [0]);
  };
  function watch() {
    if (observer) return;
    observer = new MutationObserver(changed);
    observer.observe(document.documentElement || document, {
      childList: true, subtree: true, characterData: true, attributes: true,
      attributeFilter: ["style", "class", "hidden", "src", "srcdoc", "open"],
    });
    document.addEventListener("load", loaded, true);   // frames and pictures
    document.addEventListener("visibilitychange", checkNow);
    window.addEventListener("focus", poke);
    window.addEventListener("blur", checkNow);
  }
  function unwatch() {
    if (!observer) return;
    observer.disconnect();
    observer = null;
    document.removeEventListener("load", loaded, true);
    document.removeEventListener("visibilitychange", checkNow);
    window.removeEventListener("focus", poke);
    window.removeEventListener("blur", checkNow);
  }

  // The text of the other frames in the tab. The steps can sit in a frame
  // while the top page copies. Same-site frames (srcdoc, about:blank) are
  // read here each time; the worker can't reach those. Other sites' frames
  // come from the worker, read again after a frame was added or loaded and
  // otherwise at most every 1.5 s, since a frame can change in place.
  let workerTexts = [], workerRead = -Infinity;
  async function frameTexts() {
    if (!window.length) return "";
    const local = [];
    const read = (win, depth) => {
      for (let i = 0; i < win.length && i < 50 && depth < 5; i++) {
        try {
          const root = win[i].document.body || win[i].document.documentElement;
          if (root) local.push(String(root.innerText ?? root.textContent ?? "").slice(0, DATA.maxPage * 2));
          read(win[i], depth + 1);
        } catch {
          // Another site's frame.
        }
      }
    };
    read(window, 0);
    if (framesDirty || performance.now() - workerRead >= 1500) {
      framesDirty = false;
      workerRead = performance.now();
      try {
        const texts = await ext.runtime.sendMessage({ type: "CLICKFIX_FRAMES" });
        workerTexts = Array.isArray(texts) ? texts.filter(text => typeof text === "string") : [];
      } catch {
        framesDirty = true;   // no worker answer: judge what we have, ask again next time
      }
    }
    return [...local, ...workerTexts].join("\n");
  }

  // A copied command seen on screen in any check stays shown: on a docs site
  // that changes pages in place, the next page (a help page that says "press
  // Win + R") mustn't turn an install command copied earlier into a warning.
  const everShown = new Set();
  async function check() {
    const page = pageText(), shown = shownText();
    const judgeAll = others => {
      for (const [frame, { set, shown: frameShown }] of groups) {
        const all = plain(`${page}\n${frame}\n${others}`, DATA.maxPage);
        const seen = plain(`${shown}\n${frameShown}`, DATA.maxPage);
        let hidden = overflow;
        for (const command of set) {
          if (everShown.has(command)) continue;
          if (isShown(command, seen)) everShown.add(command);
          else hidden = true;
        }
        if (verdict(all, !hidden, seen)) return true;
      }
      return false;
    };
    if (judgeAll("")) return true;
    const others = await frameTexts();
    return Boolean(others) && judgeAll(others);
  }

  // Checks again a few times after the latest copy (the steps often appear
  // after it), at most once every 250 ms however often the page copies. One
  // check at a time: a check asked for while one waits on frame text runs
  // after it.
  let marks = [], timer = 0, lastRun = -Infinity, checking = false, again = false;
  // New checks are added to those still due, so a re-check never cancels the
  // 1.5 s and 4 s checks after a copy.
  function schedule(gap = 250, delays = DELAYS) {
    const now = performance.now();
    marks = [...marks.filter(mark => mark > now), ...delays.map(delay => now + delay)].sort((a, b) => a - b);
    clearTimeout(timer);
    timer = setTimeout(run, Math.max(0, lastRun + gap - now));
  }
  async function run() {
    timer = 0;
    if (warned) return;
    if (checking) {
      again = true;
      return;
    }
    checking = true;
    const now = lastRun = performance.now();
    marks = marks.filter(mark => mark > now);
    let found = false;
    try {
      found = await check();
    } finally {
      checking = false;
    }
    if (found && !warned) {
      warned = true;
      unwatch();
      // The worker shows the warning on CatPhish's own page, out of the
      // page's reach, unless the person trusts this site.
      ext.runtime.sendMessage({ type: "CLICKFIX_WARN" }).catch(() => {});
      return;
    }
    if (again) {
      again = false;
      if (!timer) timer = setTimeout(run, 250);
    } else if (marks.length && !timer) {
      timer = setTimeout(run, Math.max(250, marks[0] - performance.now()));
    } else if (!timer && window.length && performance.now() <= watchUntil) {
      // Another site's frame can change without this page noticing: while
      // watching, look again every 2 s when the tab has frames.
      timer = setTimeout(() => idle(run), 2000);
    }
  }

  // A frame hands each new command to its top frame, and the latest one again
  // a little later with the frame's text as it is then.
  const sent = new Set();
  let resend = 0, last = "";
  const send = copied => ext.runtime.sendMessage({
    type: "CLICKFIX_COPIED", copied, frameText: pageText(), frameShown: shownText(),
  }).catch(() => {});
  function forward(copied, command) {
    if (!sent.has(command)) {
      if (sent.size >= 1000) sent.clear();
      sent.add(command);
      send(copied);
    }
    last = copied;
    clearTimeout(resend);
    resend = setTimeout(() => send(last), 1500);
  }

  // Known installers and anything that isn't a remote command are dropped.
  function copiedText(copied) {
    if (typeof copied !== "string" || !copied) return;
    copied = copied.slice(0, COPY_LIMIT + 1);
    const command = remoteCopy(copied);
    if (command === null) return;
    // A top frame's copies also go to the tab that opened this one (a
    // popup), whose page may show the steps.
    if (isTop) add(command, "");
    forward(copied, command);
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
        const command = remoteCopy(message.copied.slice(0, COPY_LIMIT + 1));
        const frame = String(message.frameText || "").slice(0, DATA.maxPage * 8);
        const frameShown = String(message.frameShown || "").slice(0, DATA.maxPage * 8);
        if (command !== null) add(command, frame, frameShown);
      }
    });
  }
})();

// The opt-in "paste this command" page guard. It runs only while the setting is
// on, and everything happens on this device: it never sends page text, the
// copied text or the address anywhere, and it never touches the clipboard.
//
// clickfix-hook.js (in the page's own world) reports text the page itself puts
// on the clipboard. This script warns only when both are true:
//   1. the copied text is a command that runs something, and
//   2. the page, or its top frame, tells the visitor to paste it into the Run
//      box, Terminal, PowerShell or the File Explorer address bar.
// A command on its own (install guides, docs with copy buttons) never warns.
// Patterns come from clickfix-patterns.js, generated from threadline/clickfix.py.

(() => {
  const DATA = globalThis.CatPhishClickFixData;
  if (!DATA || globalThis.CatPhishClickFix) return;

  const P = Object.fromEntries(Object.entries(DATA.patterns).map(([name, source]) => [name, new RegExp(source)]));
  const ABOUT = DATA.about.map(source => new RegExp(source));
  const LONG_WORD = new RegExp(DATA.longWord, "g");
  const LINKS = new RegExp(DATA.patterns.link, "g");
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

  function isCommandPlain(command) {
    return P.stealth.test(command) || P.remote.test(command) || P.launcher.test(command);
  }

  // Docs show the command they copy. A fake check hides it.
  function isShown(command, page) {
    const start = command.slice(0, 48).trim();
    return start.length >= 8 && page.includes(start);
  }

  // Why the page earns a warning, or "" for none. `copied` is what the page put
  // on the clipboard, `pageText` the text of the page and its top frame.
  function judge(copied, pageText) {
    const command = plain(copied, MAX_COPIED);
    if (!isCommandPlain(command)) return "";
    const page = plain(pageText, DATA.maxPage);
    // An article about the trick quotes the steps and the command.
    if (ABOUT.filter(kind => kind.test(page)).length >= 2) return "";
    const shown = isShown(command, page);
    const stealth = P.stealth.test(command);
    const installer = knownInstaller(command);
    let readTo = -DATA.around, left = DATA.maxSteps;
    for (const step of page.matchAll(new RegExp(P.open.source, "g"))) {
      if (step.index < readTo + DATA.around / 2) continue;
      readTo = step.index;
      const near = page.slice(Math.max(0, step.index - DATA.around), step.index + step[0].length + DATA.around);
      const paste = P.paste.test(near), enter = P.enter.test(near);
      if (paste || enter) {
        const human = P.human.test(near);
        const runBox = P.runBox.test(near) || P.explorer.test(near) || P.keysOnly.test(near);
        if (shown) {
          // Only a command built to hide itself, with fake-check steps.
          if (stealth && (runBox || human)) return "shown-stealth";
        } else if (runBox) {
          return "run-box";
        } else if (human) {
          return "human-check";
        } else if (paste && enter && !installer && (P.copied.test(near) || P.check.test(near))) {
          return "terminal";
        }
      }
      if (!--left) break;
    }
    // A picture of the keys whose letter couldn't be read.
    const key = !shown && page.match(P.winKey);
    if (key) {
      const near = page.slice(Math.max(0, key.index - DATA.around), key.index + key[0].length + DATA.around);
      if (P.human.test(near)) return "human-check";
    }
    return "";
  }

  function isCommand(text) {
    return isCommandPlain(plain(text, MAX_COPIED));
  }

  globalThis.CatPhishClickFix = { plain, judge, isCommand };

  const ext = globalThis.chrome;
  if (typeof document === "undefined" || !ext?.runtime?.id) return;

  // --- In the browser --------------------------------------------------------

  const EVENT = "catphish-clickfix-copy";
  const HOST_ID = "catphish-clickfix-guard";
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
        if (warned) return;
        if (judge(copied, `${pageText()}\n${frameText || ""}`)) warn();
      }, delay);
    }
  }

  async function warn() {
    if (warned) return;
    warned = true;
    try {
      const { clickfixTrusted = [] } = await ext.storage.local.get("clickfixTrusted");
      if (Array.isArray(clickfixTrusted) && clickfixTrusted.includes(location.hostname)) return;
    } catch {
      // Storage unreadable: warn anyway.
    }
    showOverlay();
  }

  function forward(copied) {
    const send = () => ext.runtime.sendMessage({ type: "CLICKFIX_COPIED", copied, frameText: pageText() })
      .catch(() => {});
    send();
    setTimeout(send, 1500);
  }

  document.addEventListener(EVENT, event => {
    const copied = typeof event.detail === "string" ? event.detail.slice(0, MAX_COPIED) : "";
    if (!copied || reports >= 5 || !isCommand(copied)) return;
    reports++;
    if (isTop) consider(copied, "");
    else forward(copied);
  }, true);

  if (isTop) {
    ext.runtime.onMessage.addListener(message => {
      if (message?.type === "CLICKFIX_CHECK" && typeof message.copied === "string" && isCommand(message.copied)) {
        consider(message.copied.slice(0, MAX_COPIED), String(message.frameText || "").slice(0, DATA.maxPage));
      }
    });
  }

  const CSS = `
    :host { all: initial; }
    .veil { position: fixed; inset: 0; z-index: 2147483647; display: grid; place-items: center;
      background: rgba(20, 12, 8, 0.86); font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
    .card { box-sizing: border-box; width: min(520px, calc(100vw - 32px)); padding: 28px; border-radius: 16px;
      background: #fffaf5; color: #2b1d14; box-shadow: 0 20px 60px rgba(0, 0, 0, 0.45); }
    .brand { margin: 0 0 12px; font-size: 13px; font-weight: 600; color: #b4441a; }
    h1 { margin: 0 0 12px; font-size: 24px; line-height: 1.25; }
    p { margin: 0 0 12px; }
    .small { font-size: 14px; color: #5c4637; }
    .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 16px; margin-top: 20px; }
    button { font: inherit; cursor: pointer; border-radius: 10px; }
    .leave { padding: 12px 20px; border: 0; background: #b4441a; color: #fff; font-weight: 600; }
    .trust { padding: 4px; border: 0; background: none; color: #5c4637; font-size: 13px; text-decoration: underline; }
    button:focus-visible { outline: 3px solid #2b6cb0; outline-offset: 2px; }
    @media (prefers-color-scheme: dark) {
      .card { background: #23180f; color: #f6ece3; }
      .small, .trust { color: #d7c4b5; }
      .brand { color: #ff9a6b; }
    }`;

  function showOverlay() {
    const host = document.createElement("div");
    host.id = HOST_ID;
    const root = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = CSS;
    const veil = document.createElement("div");
    veil.className = "veil";
    const card = document.createElement("div");
    card.className = "card";
    card.setAttribute("role", "alertdialog");
    card.setAttribute("aria-modal", "true");
    card.setAttribute("aria-labelledby", "cp-title");
    card.setAttribute("aria-describedby", "cp-body");
    const line = (tag, text, className, id) => {
      const el = document.createElement(tag);
      el.textContent = text;
      if (className) el.className = className;
      if (id) el.id = id;
      return el;
    };
    const leave = line("button", "Leave this page", "leave");
    const trust = line("button", "I trust this site", "trust");
    leave.type = trust.type = "button";
    const actions = line("div", "", "actions");
    actions.append(leave, trust);
    card.append(
      line("p", "CatPhish", "brand"),
      line("h1", "Don't paste anything from this page", "", "cp-title"),
      line("p", "Real sites never ask you to paste anything into Windows Run or Terminal. Close this page.", "", "cp-body"),
      line("p", "This page put a command on your clipboard and told you to run it. That is how many fake "
        + "checks install harmful software. If you already ran it, disconnect from the internet and get "
        + "the device checked.", "small"),
      line("p", "Checked on this device. Nothing was sent to CatPhish.", "small"),
      actions);
    veil.append(card);
    root.append(style, veil);

    let removed = false;
    const keep = new MutationObserver(() => {
      if (!removed && !host.isConnected) document.documentElement.append(host);
    });
    const close = () => {
      removed = true;
      keep.disconnect();
      host.remove();
    };
    leave.addEventListener("click", () => {
      ext.runtime.sendMessage({ type: "CLICKFIX_LEAVE" }).catch(() => {}).finally(() => {
        // If the tab couldn't be closed, leave the page instead.
        setTimeout(() => location.replace("about:blank"), 300);
      });
    });
    trust.addEventListener("click", async () => {
      close();
      try {
        const { clickfixTrusted = [] } = await ext.storage.local.get("clickfixTrusted");
        const list = Array.isArray(clickfixTrusted) ? clickfixTrusted.filter(site => site !== location.hostname) : [];
        await ext.storage.local.set({ clickfixTrusted: [...list, location.hostname].slice(-500) });
      } catch {
        // Not remembered: the warning can come back on this site.
      }
    });
    // Keep keys inside the card so the page can't take them.
    veil.addEventListener("keydown", event => {
      event.stopPropagation();
      if (event.key === "Tab") {
        event.preventDefault();
        (root.activeElement === leave ? trust : leave).focus();
      }
    });
    document.documentElement.append(host);
    keep.observe(document.documentElement, { childList: true });
    leave.focus();
  }
})();

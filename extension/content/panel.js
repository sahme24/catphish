// Shared by the isolated inbox panel and the toolbar. The colours come from
// whichever one it is shown in (STYLES in mail.js, or theme.css). Only display text and
// server-captured JPEGs. Never embed the destination or request its favicon.
globalThis.CatPhishPanel = (() => {
  const css = `
    .cp-evidence { margin: 12px 0 0; overflow-wrap: anywhere; }
    .cp-evidence summary { cursor: pointer; min-height: 46px; padding: 8px 0; font-weight: 600; }
    .cp-evidence details { border-top: 1px solid var(--line); }
    .cp-evidence details[open] { padding-bottom: 6px; }
    .cp-evidence p { margin: 4px 0 8px; }
    .cp-evidence details > p { margin: 0 0 6px; }
    .cp-evidence .cp-tag { margin: 16px 0 4px; font-weight: 600; }
    .cp-evidence img { display: block; width: 100%; height: auto; border: 1px solid var(--line); border-radius: var(--radius-sm); margin: 6px 0 4px; }
    .cp-evidence button { width: 100%; min-height: 44px; margin: 12px 0 0; padding: 8px 16px; border: 1px solid var(--line-strong); border-radius: var(--radius-control);
      background: transparent; color: var(--ink); cursor: pointer; font: inherit; font-weight: 600; }
    .cp-evidence button + p { margin: 6px 0 0; color: var(--dim); font-size: var(--text-sm); }
    .cp-evidence button:hover, .cp-ask button:hover, .cp-ask a:hover { background: var(--panel); }
    .cp-evidence button:disabled, .cp-ask button:disabled { opacity: .55; cursor: progress; }
    .cp-evidence button:disabled:hover { background: transparent; }
    /* While Investigate deeper runs, its status line becomes the progress box. */
    .cp-evidence button:disabled + p { display: flex; align-items: center; gap: 12px; margin-top: 8px; padding: 12px 14px;
      border-radius: var(--radius-control); background: var(--panel); color: var(--ink); font-size: 14px; font-weight: 600; }
    .cp-evidence button:disabled + p::before { content: ""; flex: none; width: 16px; height: 16px; border-radius: 50%;
      border: 2px solid var(--line-strong); border-top-color: var(--cat); animation: cp-turn .8s linear infinite; }
    @keyframes cp-turn { to { transform: rotate(360deg); } }
    .cp-evidence [role=list] { display: grid; }
    .cp-evidence [role=listitem] { display: grid; grid-template-columns: 22px 1fr; gap: 1px 8px; padding: 10px 0; border-top: 1px solid var(--line); }
    .cp-evidence [role=listitem]:first-child { border-top: 0; padding-top: 2px; }
    .cp-evidence [role=listitem] i { display: block; font-style: normal; font-weight: 700; line-height: 20px; color: var(--dim); }
    .cp-evidence [role=listitem] b { font-weight: 600; }
    .cp-evidence [role=listitem] span { grid-column: 2; color: var(--dim); }
    .cp-evidence .failed i { color: var(--ink); text-align: center; width: 15px; }
    /* Drawn marks: a cross, a tick and a dash. The text mark stays for copy and paste. */
    .cp-evidence .done i, .cp-evidence .hit i, .cp-evidence .skipped i { position: relative; width: 15px; height: 20px; font-size: 0; }
    .cp-evidence .done i::before, .cp-evidence .hit i::before, .cp-evidence .skipped i::before { content: ""; position: absolute; }
    .cp-evidence .hit i { color: var(--bad); }
    .cp-evidence .hit i::before { left: 2px; top: 5px; width: 11px; height: 11px;
      background: linear-gradient(45deg, transparent 42%, currentColor 42% 58%, transparent 58%),
        linear-gradient(-45deg, transparent 42%, currentColor 42% 58%, transparent 58%); }
    .cp-evidence .done i { color: var(--ok); }
    .cp-evidence .done i::before { left: 4px; top: 4px; width: 6px; height: 11px; border: solid currentColor; border-width: 0 2.2px 2.2px 0; transform: rotate(40deg); }
    .cp-evidence .skipped i::before { left: 2px; top: 10px; width: 10px; height: 2.2px; border-radius: 1px; background: currentColor; }
    .cp-evidence .go i { font-weight: 400; }
    .cp-ask { margin: 14px 0 0; padding-top: 12px; border-top: 1px solid var(--line); font-size: 13.5px; }
    .cp-ask p { margin: 0 0 8px; }
    .cp-ask p:empty { margin: 0; }
    .cp-ask button, .cp-ask a { display: inline-flex; align-items: center; vertical-align: middle; box-sizing: border-box; min-height: 36px; padding: 6px 14px; margin: 0 6px 6px 0;
      border: 1px solid var(--line-strong); border-radius: var(--radius-control);
      background: transparent; color: var(--ink); cursor: pointer; font: inherit; font-size: 14px; font-weight: 600; text-decoration: none; }
    .cp-limit { margin: 12px 0; padding: 12px 14px; border: 1px solid var(--line-strong); border-radius: 12px; font-size: 13.5px; }
    .cp-limit p { margin: 0 0 8px; }
    .cp-limit a { color: var(--ink); font-weight: 600; text-decoration: underline; text-decoration-thickness: 1px; text-underline-offset: 3px; }
    .cp-progress { padding: 8px 0; font-size: 14px; font-weight: 600; overflow-wrap: anywhere; }
    .cp-evidence :focus-visible, .cp-ask :focus-visible, .cp-limit :focus-visible { outline: 2px solid var(--ink); outline-offset: 2px; }
    .cp-evidence p:focus, .cp-ask p:focus { outline: none; }
    .cp-evidence summary:focus-visible { outline-offset: -2px; border-radius: var(--radius-sm); }
    @media (pointer: coarse) { .cp-evidence button, .cp-ask button, .cp-ask a { min-height: 44px; } }
    @media (prefers-reduced-motion: reduce) { .cp-evidence button:disabled + p::before { animation: none; } }
  `;
  function node(tag, text, className) {
    const n = document.createElement(tag);
    if (text) n.textContent = text;
    if (className) n.className = className;
    return n;
  }

  const LIMITS = "3 free AI scans a day without an account. 10 a day with a free account.";

  function clock(iso) {
    const at = new Date(iso || "");
    return Number.isNaN(at.getTime()) ? "" : at.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  }

  // Ends a sentence once. Some languages write times like "7:00 p.m.", which
  // already end in a full stop.
  function sentence(text) {
    const words = String(text || "").trim();
    return !words || /[.!?]$/.test(words) ? words : words + ".";
  }

  // "at 3:00 PM", "tomorrow at 12:00 AM" or "on Sat at 9:00 AM", so it reads
  // on after "Your next scan unlocks".
  function when(iso) {
    const time = clock(iso);
    if (!time) return "";
    const at = new Date(iso);
    const now = new Date();
    if (at.toDateString() === now.toDateString()) return `at ${time}`;
    const tomorrow = new Date(now);
    tomorrow.setDate(now.getDate() + 1);
    if (at.toDateString() === tomorrow.toDateString()) return `tomorrow at ${time}`;
    return `on ${at.toLocaleDateString([], { weekday: "short" })} at ${time}`;
  }

  // Shown where the daily AI scans, or a guest's scans, run out.
  function limitNote(lead) {
    const box = node("div", "", "cp-limit");
    if (lead) box.append(node("p", lead));
    const link = node("a", "Open the website");
    link.href = "https://catphishai.com/scan";
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    box.append(link);
    return box;
  }

  const MARKS = { done: ["✓", "Done"], hit: ["✕", "Warning sign"],
    skipped: ["–", "Skipped"], failed: ["!", "Didn't work"] };

  function row(mark, name, detail, status) {
    const item = node("div", "", status);
    item.setAttribute("role", "listitem");
    const icon = node("i", mark[0]);
    if (mark[1]) {
      icon.setAttribute("role", "img");
      icon.setAttribute("aria-label", mark[1]);
    }
    item.append(icon, node("b", name));
    if (detail) item.append(node("span", detail));
    return item;
  }

  function list(title, rows, open) {
    const details = node("details");
    details.open = open;
    const items = node("div");
    items.setAttribute("role", "list");
    items.append(...rows);
    details.append(node("summary", title), items);
    return details;
  }

  // The server's own account of this scan: every check and how it ended, then
  // who received what. A server without one sends a short summary instead.
  function account(data) {
    const out = [];
    if (data.checks?.length) {
      out.push(list("What we checked",
        data.checks.map(c => row(MARKS[c.status] || MARKS.skipped, c.name, c.detail, c.status)), true));
    } else if (data.coverage) out.push(node("p", data.coverage));
    if (data.leftDevice?.length) {
      out.push(list("What left your device", data.leftDevice.map(s => row(["→"], s.to, s.what, "go")), true));
    }
    const score = Math.round(Number(data.score));
    if (Number.isFinite(score)) {
      const details = node("details");
      details.append(node("summary", "Risk score"),
        node("p", `${score} out of 100, from the warning signs we found. Higher means more of them.`));
      out.push(details);
    }
    return out;
  }

  // Asks about a live result only. Sends the answer, never message content.
  function ask(data) {
    if (data.cached || !data.answer) return null;
    const box = node("div", "", "cp-ask");
    const question = node("p", "Was this right?"), choices = node("div"), status = node("p");
    status.setAttribute("role", "status");
    status.tabIndex = -1;
    const show = (text, options) => {
      question.textContent = text;
      choices.replaceChildren(...options.map(([label, pick]) => {
        const button = node("button", label);
        button.type = "button";
        button.addEventListener("click", event => { if (event.isTrusted) pick(); });
        return button;
      }));
    };
    const send = async (rating, correctLabel = "") => {
      for (const button of choices.children) button.disabled = true;
      // A disabled or removed button drops the focus, and the next key would
      // reach the inbox's own shortcuts. Keep it in the panel.
      status.focus({ preventScroll: true });
      let res;
      try {
        res = await chrome.runtime.sendMessage(
          { type: "FEEDBACK", id: data.id, answer: data.answer, rating, correctLabel });
      } catch { /* The extension was updated under this page. */ }
      if (res?.ok) {
        choices.remove();
        question.remove();
        status.textContent = "Thanks. We saved your answer, not the message.";
        return;
      }
      for (const button of choices.children) button.disabled = false;
      status.textContent = res?.error || "Could not send your answer. Reload and try again.";
    };
    show("Was this right?", [
      ["Yes", () => send("accurate")],
      ["No", () => {
        show("What was it really?", [["A scam", () => send("wrong", "phish")],
          ["A real message", () => send("wrong", "legit")], ["Not sure", () => send("wrong", "unsure")]]);
        choices.firstChild.focus();
      }],
      ["Not sure", () => send("unsure")],
    ]);
    box.append(question, choices, status);
    return box;
  }

  // Local context is displayed alongside the server score. Never turn one
  // ambiguous phrase or a tracking redirect into a verdict on its own.
  function localChecks(text, body) {
    const notes = [];
    const normalized = text.slice(0, 20000).normalize("NFKC").replace(/[\u200B-\u200D\uFEFF]/g, "");
    if (/\b(?:share|send|enter|confirm|reply with|provide|verify)\b.{0,45}\b(?:password|passcode|security code|one.time code|bank details|card number)\b/i.test(normalized)) {
      notes.push("The wording asks for account or payment details. Check another way before you give any.");
    }
    if (/\b(?:gift cards?|wire transfer|crypto(?:currency)?|bitcoin)\b/i.test(normalized)) {
      notes.push("Mentions a payment method that can be difficult to reverse.");
    }
    if (body) {
      for (const link of Array.from(body.querySelectorAll("a[href]")).slice(0, 100)) {
        if (!link.getClientRects().length || getComputedStyle(link).visibility !== "visible") continue;
        const label = (link.innerText || "").trim();
        if (!/^https?:\/\/\S+$/i.test(label)) continue;
        try {
          if (new URL(label).hostname !== new URL(link.href).hostname) {
            notes.push("A web address in the message goes to a different site. Mail services can also rewrite links.");
            break;
          }
        } catch { /* malformed display text */ }
      }
      if (body.querySelector('form input[type=password], form input[autocomplete="one-time-code"]')) {
        notes.push("The message contains a form requesting a password or code.");
      }
      if (body.querySelector('form input[type=hidden]')) {
        notes.push("There are hidden form fields. These also occur in ordinary forms.");
      }
      notes.push("The inbox view doesn't show the email's hidden sending details, so we couldn't check them here.");
    }
    return notes;
  }

  function run(message, progress, finish) {
    const port = chrome.runtime.connect({ name: "catphish-v2" });
    let done = false;
    // A long browser visit or model turn can outlast a worker's idle window.
    const tick = setInterval(() => port.postMessage({ type: "PING" }), 20000);
    function close() {
      done = true;
      clearInterval(tick);
      port.disconnect();
    }
    port.onDisconnect.addListener(() => {
      void chrome.runtime.lastError;
      clearInterval(tick);
      if (!done) finish({ ok: false, error: "Connection lost. Try again." });
    });
    port.onMessage.addListener(event => {
      if (done) return;
      if (event.status) return progress(event.status);
      close();
      finish(event);
    });
    port.postMessage(message);
    return close;
  }

  function evidence(data, investigate) {
    const box = node("div", "", "cp-evidence");
    const title = text => node("p", text, "cp-tag");
    if (data.aiLimitReached && !data.deep) {
      const back = clock(data.refreshAt);
      box.append(limitNote("You've used today's AI scans, so this was a basic scan: no AI review, and no links opened. " +
        "Basic scans keep going with no daily limit." +
        (back ? " " + sentence(`AI scans are back at ${back}`) : "")));
    }
    box.append(...account(data));
    if (data.cached) {
      box.append(node("p", "Saved result. Scan again for the details and screenshots."));
      return box;
    }
    if (data.hasAiSummary) box.append(title(data.deep ? "Deeper AI review" : "AI review"), node("p", data.summary));
    if (data.local?.length) {
      const details = node("details");
      details.open = data.local.length > 1 || !data.local[0].startsWith("The inbox");
      details.append(node("summary", "On this device"), ...data.local.map(note => node("p", note)));
      box.append(details);
    }
    const visits = [...(data.visits || []), ...(data.captures || [])];
    if (visits.length) {
      box.append(title("Where the links go"));
      for (const visit of visits) {
        const details = node("details");
        details.append(node("summary", `${visit.domain} · ${visit.status}${visit.jpeg ? " · Screenshot" : ""}`));
        if (visit.path && visit.path !== visit.domain) details.append(node("p", visit.path));
        if (visit.note) details.append(node("p", visit.note));
        if (visit.signal) details.append(node("p", visit.signal));
        if (visit.jpeg) {
          const img = node("img");
          img.alt = "Screenshot of " + visit.domain;
          img.referrerPolicy = "no-referrer";
          img.src = "data:image/jpeg;base64," + visit.jpeg;
          details.append(img);
        } else details.append(node("p", "No screenshot available for this link."));
        box.append(details);
      }
    }
    if (data.steps?.length) {
      const log = node("details");
      log.append(node("summary", "Investigation steps"), ...data.steps.map(step => node("p", step)));
      box.append(log);
    }
    if (data.case && !data.deep) {
      const button = node("button", "Investigate deeper");
      button.type = "button";
      const status = node("p", "Uses one deep review. The AI may check more links in isolation.");
      status.setAttribute("role", "status");
      status.tabIndex = -1;
      button.addEventListener("click", event => {
        if (!event.isTrusted || button.disabled) return;
        button.disabled = true;
        status.textContent = "Starting the investigation…";
        status.focus({ preventScroll: true }); // A disabled button drops the focus.
        investigate(text => { status.textContent = text; }, error => {
          button.disabled = false;
          status.textContent = error + " Your original result is still shown.";
        });
      });
      box.append(button, status);
    }
    return box;
  }

  const STORE = chrome.runtime.getURL("").startsWith("moz-extension:")
    ? "https://addons.mozilla.org/firefox/addon/catphish-ai-scam-email-checker/reviews/"
    : "https://chromewebstore.google.com/detail/odannfdijmddamkgnfgodpklipcpimoo/reviews";

  // Asks for a store rating after a week and 5 finished scans. It stops for
  // good once someone answers, or after it was shown 3 times. Never under a
  // warning, where it would get in the way. Everyone gets the same link.
  function rate(data) {
    const box = node("div", "", "cp-ask");
    box.hidden = true;
    if (data.cached || data.verdict !== "clean") return box;
    const save = async change => {
      const { usage = {} } = await chrome.storage.local.get("usage");
      await chrome.storage.local.set({ usage: { ...usage, ...change } });
    };
    (async () => {
      const { usage = {} } = await chrome.storage.local.get("usage");
      const seen = usage.seen || 0;
      if (usage.done || seen >= 3 || !(usage.scans >= 5) || Date.now() - usage.since < 7 * 86400000) return;
      await save({ seen: seen + 1 });
      const text = node("p", "Enjoying CatPhish? An honest rating helps other people find it.");
      text.tabIndex = -1;
      const choices = node("div"), link = node("a", "Rate CatPhish"), no = node("button", "No thanks");
      link.href = STORE;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      no.type = "button";
      link.addEventListener("click", event => { if (event.isTrusted) save({ done: true }).catch(() => {}); });
      no.addEventListener("click", event => {
        if (!event.isTrusted) return;
        save({ done: true }).catch(() => {});
        text.textContent = "No problem. We won't ask again.";
        text.focus({ preventScroll: true }); // A removed button drops the focus.
        choices.remove();
      });
      choices.append(link, no);
      box.append(text, choices);
      box.hidden = false;
    })().catch(() => {}); // The extension was updated under this page.
    return box;
  }

  // A mail page can't read theme.css, and a shadow root can't hold
  // @font-face. The two faces join the page's font list under names of our
  // own, so a page font called Figtree is left alone. Nothing downloads until
  // the card draws text with them. Without them the card uses system fonts.
  let fontsAdded = false;
  function fonts() {
    if (fontsAdded) return;
    fontsAdded = true;
    try {
      for (const [family, file, weight] of [["CatPhish Figtree", "figtree", "300 900"], ["CatPhish Gabarito", "gabarito", "400 900"]]) {
        const url = chrome.runtime.getURL(`fonts/${file}.woff2`);
        document.fonts.add(new FontFace(family, `url("${url}") format("woff2")`, { weight, display: "swap" }));
      }
    } catch { /* The extension was updated under this page, or fonts are off. */ }
  }

  return Object.freeze({ css, LIMITS, localChecks, run, evidence, ask, rate, limitNote, fonts, sentence, when });
})();

// CatPhish for Gmail and Outlook on the web: a small round badge in the
// bottom-right corner of the message you have open. Click it to check that
// message; the verdict shows on the badge and in a compact card above it.
// Where that corner would lie on the message's words or links, the badge folds
// into a tab at the side of the reading pane.
//
// Ground rules this file keeps:
// - Nothing leaves the page until the user clicks the badge. Opening a message
//   only reads the DOM to place the badge (and asks the extension's own
//   session cache whether this message was already checked).
// - Nothing in the page is added, resized or restyled: the badge and card float
//   over it from their own element beside the page's body.
// - Idle when no message is open: one debounced MutationObserver, no polling,
//   and it disconnects while the tab is hidden.
// - All UI lives in a closed shadow root built with DOM APIs and textContent.
//   Server and email strings never go through innerHTML.
(() => {
  "use strict";
  if (window.__catphishBadge) return; // the script can be injected twice after an update
  window.__catphishBadge = true;

  const BADGE_SIZE = 30;
  const INSET = 10; // gap between the badge and the message body's corner
  const TAB_WIDTH = 24; // the badge folded into a tab
  const MARK_UP = 7; // how far a result's mark stands out above the badge
  const MARK_LEFT = 10; // and to its left
  const TAB_MARK_UP = 14; // a tab is narrow, so its mark stands above the cat
  // What of a message can be clicked, with what is drawn inside it. Its words
  // are found on their own.
  const CLICKABLE = 'a[href], a[href] *, area[href], button, button *, input, select, textarea, summary, img[usemap], ' +
    '[role="button"], [role="button"] *, [role="link"], [role="link"] *';
  const CARD_GAP = 10; // gap between the badge and the card above it
  const VIEW_MARGIN = 8;
  const CHECK_DELAY_MS = 150;
  const IDLE_LABEL = "Check this email with CatPhish";

  // Labels match threadline/outcome.py; the server's own label wins when
  // present. Never "clean": no check can promise a message is safe. The mark
  // sits on the badge, so the result never depends on colour alone.
  const VERDICTS = {
    clean: { label: "Nothing found", mark: "–", color: "#43C774" },
    suspicious: { label: "Be careful", mark: "?", color: "#F2B640" },
    malicious: { label: "Likely scam", mark: "!", color: "#FF6257" },
  };

  // The monoline lynx from static/favicon.svg.
  const LYNX_PATHS = [
    "M11.6 11.4 Q14.4 11.4 16.6 12.6 C20.4 15.2 22.8 18.8 25.0 21.8 Q32 23.2 39.0 21.8 C41.2 18.8 43.6 15.2 47.4 12.6 Q49.6 11.4 52.4 11.4",
    "M17.8 7.8 Q17.0 10.2 16.6 12.6 C15.2 18.2 15.4 23.8 17.4 28.4 C21.2 29.4 24.8 30.8 26.2 33.4 C26.6 35.8 26.6 39.2 26.6 42.4",
    "M46.2 7.8 Q47.0 10.2 47.4 12.6 C48.8 18.2 48.6 23.8 46.6 28.4 C42.8 29.4 39.2 30.8 37.8 33.4 C37.4 35.8 37.4 39.2 37.4 42.4",
    "M17.4 28.4 C14.6 32.0 12.6 35.6 12.8 39.4 C13.0 42.8 16.2 44.6 19.2 46.4 C21.6 47.8 23.6 50.6 26.6 50.2 C28.8 49.9 30.5 48.4 32.0 46.8 C34.2 44.6 36.2 43.4 37.4 42.4",
    "M46.6 28.4 C49.4 32.0 51.4 35.6 51.2 39.4 C51.0 42.8 47.8 44.6 44.8 46.4 C42.4 47.8 40.4 50.6 37.4 50.2 C35.2 49.9 33.5 48.4 32.0 46.8 C29.8 44.6 27.8 43.4 26.6 42.4",
    "M26.6 42.2 Q32 40.8 37.4 42.2",
    "M25.0 50.4 C26.8 54.8 29.2 56.2 32.0 56.2 C34.8 56.2 37.2 54.8 39.0 50.4",
  ];

  // The badge shows the lynx a little smaller than its box, set by eye: the ears reach further
  // out than the chin, so a cat centred by its outline looks crowded at the top of a circle.
  const BADGE_VIEW = "-10.735 -12.05 85.47 85.47";

  const STYLES = `
    :host { all: initial; }
    *, *::before, *::after { box-sizing: border-box; }
    [hidden] { display: none !important; }

    .badge {
      position: fixed; top: 0; left: 0;
      width: ${BADGE_SIZE}px; height: ${BADGE_SIZE}px;
      margin: 0; padding: 0; border: 0; border-radius: 50%;
      display: grid; place-items: center;
      background: #FF8B2B; color: #0A0A0A;
      cursor: pointer;
      box-shadow: 0 0 0 2px #FFFFFF, 0 3px 10px rgba(0, 0, 0, 0.28);
      transition: background-color 0.2s ease, box-shadow 0.15s ease;
    }
    /* Folded into a tab at the side of the reading pane. */
    .badge[data-tab] { width: ${TAB_WIDTH}px; border-radius: 15px 0 0 15px; box-shadow: 0 2px 8px rgba(0, 0, 0, 0.3); }
    .badge[data-tab="left"] { border-radius: 0 15px 15px 0; }
    .badge[data-tab="none"] { opacity: 0; pointer-events: none; }
    .badge[data-tab="none"]:focus-visible { opacity: 1; }
    .badge:hover { box-shadow: 0 0 0 2px #FFFFFF, 0 5px 16px rgba(0, 0, 0, 0.34); }
    .badge:focus { outline: none; }
    .badge:focus-visible { box-shadow: 0 0 0 2px #FFFFFF, 0 0 0 4px #0A0A0A; }
    .badge svg { width: ${BADGE_SIZE}px; height: ${BADGE_SIZE}px; display: block; pointer-events: none; }
    .badge[data-tab] svg { width: ${TAB_WIDTH}px; height: ${TAB_WIDTH}px; }
    .badge.clean { background: ${VERDICTS.clean.color}; }
    .badge.clean.checks-only { background: #94A3B8; }
    .badge.suspicious { background: ${VERDICTS.suspicious.color}; }
    .badge.malicious { background: ${VERDICTS.malicious.color}; }

    .mark {
      position: absolute; top: -${MARK_UP}px; left: -${MARK_LEFT}px;
      min-width: 19px; height: 17px; padding: 0 5px;
      border-radius: 9px; background: #0A0A0A; color: #FFFFFF;
      font: 700 11px/17px var(--font-body);
      text-align: center;
      box-shadow: 0 0 0 1.5px #FFFFFF;
      pointer-events: none;
    }
    .badge[data-tab] .mark { top: -${TAB_MARK_UP}px; left: 2px; }

    .badge.scanning { cursor: progress; }
    .badge.scanning::after {
      content: ""; position: absolute; inset: -5px; border-radius: 50%;
      border: 2.5px solid rgba(255, 139, 43, 0.28); border-top-color: #FF8B2B;
      animation: cp-spin 0.8s linear infinite;
      pointer-events: none;
    }
    .badge[data-tab].scanning::after { inset: 3px 0; }
    @keyframes cp-spin { to { transform: rotate(360deg); } }

    /* The same colours as theme.css, which a page we don't own can't load;
       tests/test_copy.py keeps the two equal. Set on the card, so a page's
       own variables can't reach it. */
    .card {
      color-scheme: light dark;
      --bg: #0A0A0A;
      --panel: #171717;
      --line: #2A2A2A;
      --line-strong: #3D3D3D;
      --edge: #6E6E6E;
      --ink: #F6F6F6;
      --dim: #A8A8A8;
      --primary: #F6F6F6;
      --primary-hover: #D9D9D9;
      --primary-ink: #0A0A0A;
      --cat: #FF8B2B;
      --cat-ink: #0A0A0A;
      --cat-text: #FF8B2B;
      --bad: #FF6257;
      --warn: #F2B640;
      --ok: #43C774;
      --shadow: 0 16px 48px rgba(0, 0, 0, 0.5);
    }
    @media (prefers-color-scheme: light) {
      .card {
        --bg: #FFFFFF;
        --panel: #F4F4F4;
        --line: #E2E2E2;
        --line-strong: #CFCFCF;
        --edge: #8A8A8A;
        --ink: #0F0F0F;
        --dim: #5A5A5A;
        --cat-text: #A84C00;
        --primary: #0F0F0F;
        --primary-hover: #333333;
        --primary-ink: #FFFFFF;
        --bad: #C9271B;
        --warn: #8A5A00;
        --ok: #13773A;
        --shadow: 0 12px 40px rgba(0, 0, 0, 0.2);
      }
    }

    /* Layer 2 of theme.css: only the tokens the badge, the card and
       panel.js use. The faces are registered by CatPhishPanel.fonts(). */
    .badge, .card {
      --font-display: "CatPhish Gabarito", Gabarito, "CatPhish Figtree", Figtree, "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif;
      --font-body: "CatPhish Figtree", Figtree, "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif;
      --text-xs: 12px;
      --text-sm: 13px;
      --radius-sm: 6px;
      --radius-control: 10px;
    }

    .card {
      position: fixed; top: 0; left: 0;
      width: 364px; max-width: calc(100vw - ${VIEW_MARGIN * 2}px);
      max-height: min(calc(100vh - ${VIEW_MARGIN * 2}px), 500px); overflow: auto;
      background: var(--bg); color: var(--ink);
      border: 1px solid var(--line-strong);
      border-radius: 16px; padding: 14px 18px 16px;
      box-shadow: var(--shadow);
      font: 14px/1.45 var(--font-body);
      overflow-wrap: anywhere;
      -webkit-font-smoothing: antialiased;
      animation: cp-in 0.14s ease-out;
    }
    .card:focus { outline: none; }
    .card:focus-visible { box-shadow: var(--shadow), 0 0 0 2px var(--ink); }
    @keyframes cp-in { from { opacity: 0; transform: translateY(4px); } }

    .head { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; color: var(--dim); font-size: var(--text-sm); font-weight: 600; }
    /* The lynx sits on an orange tile, like the toolbar's logo. */
    .head svg { width: 22px; height: 22px; padding: 1px; border-radius: var(--radius-sm); background: var(--cat); color: var(--cat-ink); flex: none; }
    .head .brand { flex: 1; }
    .close {
      flex: none; width: 32px; height: 32px; margin: -6px -8px -6px 0; padding: 0 0 2px;
      display: grid; place-items: center; border: 0; border-radius: 8px;
      background: transparent; color: var(--dim); font: 300 24px/1 var(--font-body); cursor: pointer;
    }
    .close:hover { background: var(--panel); color: var(--ink); }

    h2 { margin: 0; font: 700 22px/1.12 var(--font-display); letter-spacing: -0.02em; }
    .answer { font-size: 46px; line-height: 0.98; letter-spacing: -0.035em; }
    .answer.clean { color: var(--ok); }
    .answer.clean.checks-only { color: var(--dim); }
    .answer.suspicious { color: var(--warn); font-size: 36px; }
    .answer.malicious { color: var(--bad); }
    .reason { margin: 8px 0 0; font-size: 16.5px; line-height: 1.3; font-weight: 600; }
    .advice { margin: 6px 0 0; color: var(--dim); }

    /* The same chevron as the toolbar's. */
    summary { display: flex; align-items: center; justify-content: space-between; gap: 12px; list-style: none; }
    summary::-webkit-details-marker { display: none; }
    summary::after {
      content: ""; flex: none; width: 8px; height: 8px; margin: -4px 4px 0;
      border: solid var(--dim); border-width: 0 1.5px 1.5px 0; transform: rotate(45deg);
    }
    [open] > summary::after { margin-top: 4px; transform: rotate(225deg); }

    .label { margin: 14px 0 6px; font-weight: 600; }
    ul { margin: 0; padding: 0; list-style: none; display: grid; gap: 8px; }
    li { position: relative; display: grid; grid-template-columns: 22px 1fr; gap: 8px; align-items: start; }
    /* The same drawn marks as the checks above: a cross, a dash and a tick. */
    li::before { content: ""; width: 10px; height: 2.2px; margin: 10px 0 0 2px; border-radius: 1px; background: var(--dim); }
    li.warn::before { background: var(--warn); }
    li.bad::before {
      width: 11px; height: 11px; margin: 5px 0 0 2px; border-radius: 0; color: var(--bad);
      background: linear-gradient(45deg, transparent 42%, currentColor 42% 58%, transparent 58%),
        linear-gradient(-45deg, transparent 42%, currentColor 42% 58%, transparent 58%);
    }
    li.ok::before {
      width: 6px; height: 11px; margin: 4px 0 0 4px; border-radius: 0; background: none;
      border: solid var(--ok); border-width: 0 2.2px 2.2px 0; transform: rotate(40deg);
    }
    .reason-title { font-weight: 600; }
    .reason-detail { color: var(--dim); display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
    .step, .verify { margin: 0; padding: 12px 14px; border-radius: var(--radius-control); background: var(--panel); }
    .verify { margin-top: 12px; }
    .verify b { font-weight: 700; }
    .plan-text { margin: 0; }
    ol.plan-list, ul.plan-list { display: block; margin: 0; padding-left: 18px; }
    ul.plan-list { list-style: disc; }
    ol.plan-list { list-style: decimal; }
    .plan-list li { display: list-item; margin: 3px 0; }
    .plan-list li::before { content: none; }
    .plan-list b { font-weight: 600; }
    details.clicked { margin-top: 14px; border-radius: var(--radius-control); padding: 0 14px; background: var(--panel); }
    /* "If you already clicked" is the urgent one. */
    details.clicked:not(.contacts) { box-shadow: inset 3px 0 0 var(--bad); }
    details.clicked.contacts { margin-top: 8px; }
    details.clicked summary { cursor: pointer; min-height: 44px; padding: 8px 0; font-weight: 600; }
    details.clicked summary:focus-visible { outline: 2px solid var(--ink); outline-offset: 2px; border-radius: var(--radius-sm); }
    details.clicked[open] { padding-bottom: 12px; }
    .message { margin: 8px 0 0; color: var(--dim); }

    /* Before the first scan: the disclosure in ruled lines, the buttons pinned under it. */
    .agree { margin-top: 10px; border-top: 1px solid var(--line); }
    .agree p { margin: 0; padding: 9px 0; border-bottom: 1px solid var(--line); font-size: 12.5px; line-height: 1.45; }
    .agree p:last-child { border-bottom: 0; }
    .agree + .foot {
      position: sticky; bottom: -16px; margin: 4px -18px -16px; padding: 12px 18px 16px;
      background: var(--bg); border-top: 1px solid var(--line);
    }
    .agree + .foot .primary { min-width: 150px; }
    .foot { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-top: 14px; }
    .foot > :only-child { margin-left: auto; }
    a.link { color: var(--ink); font-weight: 600; text-decoration: underline; text-decoration-thickness: 1px; text-underline-offset: 3px; }
    .foot a.link, .foot button { white-space: nowrap; }
    a.link:hover { text-decoration-thickness: 2px; }
    a.link:focus-visible, .ghost:focus-visible, .primary:focus-visible, .close:focus-visible { outline: 2px solid var(--ink); outline-offset: 2px; }
    .close:focus-visible { outline-offset: -2px; }
    .ghost {
      min-height: 36px; border: 0; padding: 4px 2px; background: transparent; color: var(--dim);
      font: inherit; font-weight: 500; cursor: pointer;
    }
    .ghost:hover { color: var(--ink); text-decoration: underline; text-underline-offset: 3px; }
    .primary {
      min-height: 40px; border: 0; border-radius: var(--radius-control); padding: 6px 18px;
      background: var(--primary); color: var(--primary-ink); font: inherit; font-weight: 600; cursor: pointer;
    }
    .primary:hover { background: var(--primary-hover); }
    .primary:disabled { opacity: 0.55; cursor: progress; }
    .fine { margin: 10px 0 0; color: var(--dim); font-size: var(--text-xs); }
    /* Signing in is an offer, so it stays quieter than the result. */
    .fine a.link { color: inherit; font-weight: 500; text-underline-offset: 2px; }
    .fine a.link:hover { color: var(--ink); }
    .fine button.link {
      border: 0; padding: 0; background: none; color: inherit; font: inherit; font-weight: 500;
      text-decoration: underline; text-decoration-thickness: 1px; text-underline-offset: 2px; cursor: pointer;
    }
    .fine button.link:hover { color: var(--ink); }
    .fine button.link:focus-visible { outline: 2px solid var(--ink); outline-offset: 2px; }
    @media (pointer: coarse) {
      .close { width: 44px; height: 44px; margin: -10px -14px -10px 0; }
      .ghost, .primary, details.clicked summary { min-height: 44px; }
    }

    ${CatPhishPanel.css}
    /* While a scan runs: the step it is on, in a box with a turning ring. */
    .card > .cp-progress {
      display: flex; align-items: center; gap: 12px; margin-top: 10px; padding: 12px 14px;
      border-radius: var(--radius-control); background: var(--panel);
    }
    .card > .cp-progress::before {
      content: ""; flex: none; width: 16px; height: 16px; border-radius: 50%;
      border: 2px solid var(--line-strong); border-top-color: var(--cat); animation: cp-spin 0.8s linear infinite;
    }
    .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }

    @media (prefers-reduced-motion: reduce) {
      .badge, .card { transition: none; animation: none; }
      .badge.scanning::after { animation: none; border-color: #FF8B2B; opacity: 0.55; }
      .card > .cp-progress::before { animation: none; }
    }
  `;

  // ---------------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------------

  let consentEpoch = 0;
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local" || !changes.scanConsent || changes.scanConsent.newValue === CatPhishPrivacy.version) return;
    consentEpoch++;
    cancelCurrent();
    if (current) current.error = null;
    if (ui) {
      closeCard(false);
      setBadgeIdle();
      ui.card.replaceChildren();
      ui.live.textContent = "";
    }
  });

  let cancelJob = null;
  const results = new Map(); // Active message only. Drop live evidence on navigation.
  const inflight = new Set(); // message ids with a scan running
  let current = null; // { messageId, rawId, container, body, scroller, error }
  let folded = false; // the badge stays a tab until the window or the message changes size
  let drawn = null; // the open message's words and links, until its layout changes
  let layoutObserver = null;
  let retryAfterSignIn = null; // the message whose scan runs again once signed in
  let ui = null; // built the first time a message is open
  let observer = null;
  let resizeObserver = null;
  let checkTimer = 0;
  let positionFrame = 0;
  let returnFocusOnClose = false;

  // ---------------------------------------------------------------------------
  // Small helpers
  // ---------------------------------------------------------------------------

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    for (const child of children) {
      if (child !== undefined && child !== null && child !== false) node.append(child);
    }
    return node;
  }

  function lynxSvg(view = "0 0 64 64") {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", view);
    svg.setAttribute("fill", "none");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
    g.setAttribute("stroke", "currentColor");
    g.setAttribute("stroke-width", "4.6");
    g.setAttribute("stroke-linecap", "round");
    g.setAttribute("stroke-linejoin", "round");
    for (const d of LYNX_PATHS) {
      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      path.setAttribute("d", d);
      g.append(path);
    }
    svg.append(g);
    return svg;
  }

  function safeHttpUrl(url) {
    try {
      const parsed = new URL(String(url || ""));
      return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : null;
    } catch {
      return null;
    }
  }

  function isVisible(node) {
    if (!node || !node.isConnected) return false;
    if (typeof node.checkVisibility === "function" && !node.checkVisibility()) return false;
    const rect = node.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function extensionAlive() {
    try {
      return Boolean(chrome.runtime && chrome.runtime.id);
    } catch {
      return false;
    }
  }

  // ---------------------------------------------------------------------------
  // Finding the open message
  // ---------------------------------------------------------------------------

  function safeHash(text) {
    let hash = 2166136261;
    for (let i = 0; i < text.length; i++) {
      hash ^= text.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    return (hash >>> 0).toString(36);
  }

  // Gmail tags each message with a stable data-message-id and a .a3s body.
  const GMAIL = {
    name: "Gmail",
    key: "gmail",
    // Compose windows, pop-out replies and inline replies are for writing mail,
    // not checking it, so the badge never goes there.
    inCompose(node) {
      return Boolean(node.isContentEditable || node.closest('[contenteditable="true"], [role="dialog"], .M9'));
    },
    // The message the user is reading: in a conversation, the last expanded
    // message (Gmail expands the newest one). Collapsed messages have no body.
    findMessage() {
      const containers = document.querySelectorAll("[data-message-id]");
      for (let i = containers.length - 1; i >= 0; i--) {
        const container = containers[i];
        const rawId = container.getAttribute("data-message-id");
        if (!rawId) continue;
        const body = container.querySelector(".a3s");
        if (!body || this.inCompose(container) || this.inCompose(body) || !isVisible(body)) continue;
        return { rawId, messageId: `${this.key}:${rawId}`, container, body };
      }
      return null;
    },
    same(target) {
      return target.container.getAttribute("data-message-id") === target.rawId;
    },
    // The same fields the inline button always sent: sender, Reply-To,
    // subject, the first 2,000 characters of visible body text, and up to
    // 25 http(s) links.
    extract(container) {
      const subjectEl =
        Array.from(document.querySelectorAll("h2.hP")).find(isVisible);
      const senderEl = container.querySelector("span.gD");
      // Gmail shows Reply-To only in the header details. span.g2 marks the
      // recipients ("to me"), so it must never be read as the Reply-To.
      const replyToEl = container.querySelector("[data-reply-to]");
      const bodyEl = container.querySelector(".a3s");

      const links = Array.from(bodyEl ? bodyEl.querySelectorAll("a[href]") : [])
        .filter((a) => isVisible(a) && !this.inCompose(a))
        .map((a) => a.href)
        .filter((href) => /^https?:\/\//i.test(href));

      const senderEmail = senderEl?.getAttribute("email") || "";
      const senderName = senderEl?.getAttribute("name") || senderEl?.textContent?.trim() || "";
      const sender = senderEmail
        ? senderName && senderName !== senderEmail
          ? `${senderName} <${senderEmail}>`
          : senderEmail
        : senderName;

      return {
        sender,
        replyTo: replyToEl?.getAttribute("email") || "",
        subject: subjectEl?.textContent?.trim() || "",
        links: Array.from(new Set(links)).slice(0, 25),
        bodySnippet: (bodyEl?.innerText || "").trim().slice(0, 2000),
      };
    },
  };

  // Outlook on the web (outlook.com, Microsoft 365 and the cloud.microsoft
  // host) does not expose data attributes as reliably, and its class names
  // are generated per build. These selectors use stable landmarks: the
  // reading-pane section, the document role for the message body, and the
  // item id in the URL.
  const OUTLOOK = {
    name: "Outlook",
    key: "outlook",
    inCompose(node) {
      return Boolean(node.isContentEditable || node.closest('[contenteditable="true"], [role="dialog"]'));
    },
    pane() {
      const selectors = [
        '[data-app-section="MessageReadingPane"]',
        '[data-app-section="ReadingPane"]',
        '[aria-label="Reading pane" i]',
        '[aria-label="Reading Pane" i]',
        'div[role="main"]',
      ];
      for (const selector of selectors) {
        const nodes = Array.from(document.querySelectorAll(selector)).filter(isVisible);
        if (nodes.length) return nodes[nodes.length - 1];
      }
      return null;
    },
    body(pane) {
      const selectors = [
        '[data-app-section="MessageBody"]',
        '[aria-label="Message body" i]',
        'div[role="document"]',
        ".allowTextSelection",
      ];
      for (const selector of selectors) {
        const nodes = Array.from(pane.querySelectorAll(selector))
          .filter((node) => isVisible(node) && !this.inCompose(node));
        if (nodes.length) return nodes[nodes.length - 1];
      }
      return null;
    },
    subject(container, body) {
      const direct = container.querySelector('[data-testid="message-subject"]');
      if (direct && isVisible(direct) && !body.contains(direct)) {
        return (direct.textContent || "").trim();
      }
      for (const node of container.querySelectorAll('[role="heading"]')) {
        const text = (node.textContent || "").trim();
        if (text && !body.contains(node) && isVisible(node) && !this.inCompose(node)) return text;
      }
      return "";
    },
    // Outlook marks each message's sender line with an id ending in _FROM
    // (MSG_<item>_FROM), in every language. Its text reads "Name<address>"
    // and its button's label "From: Name". The To and Cc lines sit next to
    // it, and their tokens can carry the reader's own address, so nothing
    // inside them is ever read as the sender.
    sender(container, body) {
      const recipients = '[data-testid="RecipientWell"], [id$="_TO"], [id$="_CC"], [id$="_BCC"]';
      const lines = Array.from(container.querySelectorAll(
        '[id$="_FROM"], [data-testid="message-sender"], [data-testid="message-from"]'))
        .filter((node) => isVisible(node) && !body.contains(node) && !node.closest(recipients) &&
          !this.inCompose(node) &&
          // In a conversation, the sender line just above the open message.
          (node.compareDocumentPosition(body) & Node.DOCUMENT_POSITION_FOLLOWING));
      const line = lines[lines.length - 1];
      if (!line) return "";
      const label = line.querySelector("[aria-label]")?.getAttribute("aria-label") || "";
      for (const value of [line.getAttribute("title"), line.textContent, label]) {
        const found = String(value || "").match(/[^\s<>@"]+@[^\s<>@"]+\.[^\s<>@"]+/);
        if (!found) continue;
        const name = String(value).split(found[0])[0]
          .replace(/^From\s*:?\s*/i, "").replace(/[<"]/g, "").trim();
        return name && name !== found[0] ? `${name} <${found[0]}>` : found[0];
      }
      return (label.replace(/^[^:]{1,12}:\s*/, "") || line.textContent || "").trim().slice(0, 200);
    },
    // OWA puts the item id in the URL (ItemID= or /id/); fall back to a
    // header hash so a reopened message keeps its cached verdict.
    stableId(container, body) {
      for (const source of [location.href, location.hash]) {
        const found = String(source).match(/[?&#]ItemID=([^&/?#]+)/i);
        if (found) {
          try { return decodeURIComponent(found[1]); } catch { return found[1]; }
        }
      }
      const path = location.pathname.match(/\/(?:id|read)\/([^/?#]+)/i);
      if (path) return path[1];
      for (const attr of ["data-item-id", "data-conversation-id", "data-message-id", "data-itemid"]) {
        const node = (container.closest && container.closest(`[${attr}]`)) ||
                     container.querySelector(`[${attr}]`) || document.querySelector(`[${attr}]`);
        const value = node && node.getAttribute(attr);
        if (value) return value;
      }
      return safeHash(`${this.sender(container, body)}|${this.subject(container, body)}`);
    },
    findMessage() {
      const pane = this.pane();
      if (!pane) return null;
      const body = this.body(pane);
      if (!body) return null;
      const rawId = this.stableId(pane, body);
      if (!rawId) return null;
      return { rawId, messageId: `${this.key}:${rawId}`, container: pane, body };
    },
    same(target) {
      const pane = this.pane();
      return Boolean(pane) && this.stableId(pane, target.body) === target.rawId;
    },
    extract(container) {
      const body = this.body(container) || container;
      const links = Array.from(body.querySelectorAll("a[href]"))
        .filter((a) => isVisible(a) && !this.inCompose(a))
        .map((a) => a.href)
        .filter((href) => /^https?:\/\//i.test(href));
      return {
        sender: this.sender(container, body),
        replyTo: "",
        subject: this.subject(container, body),
        links: Array.from(new Set(links)).slice(0, 25),
        bodySnippet: (body.innerText || "").trim().slice(0, 2000),
      };
    },
  };

  const PROVIDER = /(^|\.)mail\.google\.com$/i.test(location.hostname) ? GMAIL : OUTLOOK;

  function findScroller(node) {
    for (let p = node.parentElement; p && p !== document.body; p = p.parentElement) {
      const overflowY = getComputedStyle(p).overflowY;
      if (overflowY === "auto" || overflowY === "scroll" || overflowY === "overlay") return p;
    }
    return null;
  }

  function extractEmailContext(container) {
    return PROVIDER.extract(container);
  }

  // ---------------------------------------------------------------------------
  // UI: built once, lazily, inside a closed shadow root
  // ---------------------------------------------------------------------------

  function buildUi() {
    const host = document.createElement("div");
    host.setAttribute("data-catphish", "badge");
    for (const [prop, value] of [
      ["all", "initial"],
      ["position", "fixed"],
      ["top", "0"],
      ["left", "0"],
      ["width", "0"],
      ["height", "0"],
      ["z-index", "2147483000"],
      ["display", "none"],
      // "all" leaves the text direction alone, so a right-to-left inbox would
      // turn the card's English around.
      ["direction", "ltr"],
      ["unicode-bidi", "isolate"],
    ]) {
      host.style.setProperty(prop, value, "important");
    }
    const shadow = host.attachShadow({ mode: "closed" });
    CatPhishPanel.fonts();

    try {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(STYLES);
      shadow.adoptedStyleSheets = [sheet];
    } catch {
      shadow.append(el("style", { text: STYLES }));
    }

    const badge = el("button", {
      class: "badge",
      type: "button",
      "aria-label": IDLE_LABEL,
      title: IDLE_LABEL,
      "aria-haspopup": "dialog",
      "aria-expanded": "false",
      "aria-controls": "cp-card",
    });
    badge.append(lynxSvg(BADGE_VIEW));
    const mark = el("span", { class: "mark", "aria-hidden": "true", hidden: true });
    badge.append(mark);

    const card = el("div", {
      class: "card",
      id: "cp-card",
      role: "dialog",
      "aria-modal": "false",
      "aria-labelledby": "cp-title",
      tabindex: "-1",
      hidden: true,
    });
    const live = el("div", { class: "sr", "aria-live": "polite", role: "status" });

    shadow.append(badge, card, live);
    document.documentElement.append(host);

    badge.addEventListener("click", onBadgeClick);
    // Looks again before a click can come, whatever moved the message.
    badge.addEventListener("pointerover", () => {
      drawn = null;
      positionNow();
    });
    card.addEventListener("keydown", onCardKeydown);
    // Keep keystrokes inside CatPhish from reaching the page's shortcut keys
    // (for example "#" deletes the conversation).
    for (const type of ["keydown", "keypress", "keyup"]) {
      host.addEventListener(type, (event) => event.stopPropagation());
    }

    return { host, shadow, badge, mark, card, live };
  }

  function showHost(show) {
    if (!ui) return;
    ui.host.style.setProperty("display", show ? "block" : "none", "important");
  }

  function announce(text) {
    if (!ui) return;
    ui.live.textContent = "";
    // A fresh text node after a tick makes screen readers repeat it.
    setTimeout(() => {
      if (ui) ui.live.textContent = text;
    }, 30);
  }

  function setBadgeIdle() {
    const { badge, mark } = ui;
    badge.className = "badge";
    badge.removeAttribute("aria-busy");
    badge.setAttribute("aria-label", IDLE_LABEL);
    badge.title = IDLE_LABEL;
    mark.hidden = true;
    mark.textContent = "";
  }

  function setBadgeScanning() {
    const { badge, mark } = ui;
    badge.className = "badge scanning";
    badge.setAttribute("aria-busy", "true");
    badge.setAttribute("aria-label", "CatPhish is checking this email");
    badge.title = "Checking this email...";
    mark.hidden = true;
  }

  function setBadgeResult(data) {
    const { badge, mark } = ui;
    const verdict = VERDICTS[data.verdict] ? data.verdict : "suspicious";
    badge.className = `badge ${verdict}${data.checksOnly ? " checks-only" : ""}`;
    badge.removeAttribute("aria-busy");
    badge.setAttribute("aria-label", `CatPhish: ${spokenResult(data)}. Show details`);
    badge.title = `CatPhish: ${spokenResult(data)}`;
    mark.textContent = VERDICTS[verdict].mark;
    mark.hidden = false;
    schedulePosition(); // the mark stands out further than the badge
  }

  // ---------------------------------------------------------------------------
  // Card content
  // ---------------------------------------------------------------------------

  function cardHeader() {
    const close = el("button", { class: "close", type: "button", "aria-label": "Close", text: "×" });
    close.addEventListener("click", () => closeCard(true));
    const mark = lynxSvg();
    return el("div", { class: "head" }, mark, el("span", { class: "brand", text: "CatPhish" }), close);
  }

  function resultLabel(data) {
    const verdict = VERDICTS[data.verdict] ? data.verdict : "suspicious";
    return (typeof data.label === "string" && data.label) || VERDICTS[verdict].label;
  }

  // The result and, when the server gives one, its reason, for the tooltip
  // and for screen readers.
  function spokenResult(data) {
    return data.reason ? `${resultLabel(data)}. ${data.reason}` : resultLabel(data);
  }

  // The action plan (threadline/playbooks.py): the verification step, then
  // the first three parts visible, "if you already clicked" collapsed but
  // labelled, then who to contact. Text only, via textContent.
  function planNodes(data) {
    const nodes = [];
    if (data.verify) {
      nodes.push(el("p", { class: "verify" }, el("b", { text: "Check safely: " }), String(data.verify)));
    }
    const plan = data.plan;
    if (!plan || typeof plan !== "object") return nodes;
    const h = plan.headings || {};
    const list = (tag, items) => {
      const node = el(tag, { class: "plan-list" });
      for (const item of Array.isArray(items) ? items : []) node.append(el("li", { text: String(item) }));
      return node;
    };
    if (plan.wants) {
      nodes.push(el("div", { class: "label", text: h.wants || "What this message wants you to do" }));
      nodes.push(el("p", { class: "plan-text", text: String(plan.wants) }));
    }
    if (Array.isArray(plan.next_steps) && plan.next_steps.length) {
      nodes.push(el("div", { class: "label", text: h.next_steps || "What to do in the next 5 minutes" }));
      nodes.push(list("ol", plan.next_steps));
    }
    if (Array.isArray(plan.dont) && plan.dont.length) {
      nodes.push(el("div", { class: "label", text: h.dont || "What NOT to do" }));
      nodes.push(list("ul", plan.dont));
    }
    if (Array.isArray(plan.if_clicked) && plan.if_clicked.length) {
      nodes.push(
        el(
          "details",
          { class: "clicked" },
          el("summary", { text: h.if_clicked || "If you already clicked, replied or paid" }),
          list("ol", plan.if_clicked)
        )
      );
    }
    if (Array.isArray(plan.contacts) && plan.contacts.length) {
      // Collapsed too: the card has to stay small enough to sit beside the
      // message. The web result shows this part open.
      const contacts = el("ul", { class: "plan-list" });
      for (const c of plan.contacts) {
        contacts.append(el("li", null, el("b", { text: `${String(c.who || "")}: ` }), String(c.how || "")));
      }
      nodes.push(el("details", { class: "clicked contacts" }, el("summary", { text: h.contacts || "Who to contact" }), contacts));
    }
    return nodes;
  }

  function askForConsent(target, heading) {
    const { card } = ui;
    card.setAttribute("aria-describedby", "cp-desc");
    const accept = el("button", { class: "primary", type: "button", text: "Agree and scan" });
    const cancel = el("button", { class: "ghost", type: "button", text: "Cancel" });
    cancel.addEventListener("click", () => closeCard(true));
    accept.addEventListener("click", async (event) => {
      if (!event.isTrusted || !cardOpen() || !stillOpen(target)) return;
      accept.disabled = true;
      try {
        await CatPhishPrivacy.accept();
        if (stillOpen(target) && cardOpen()) startScan();
      } catch {
        if (stillOpen(target)) showError({ kind: "server", error: "Could not save consent. Nothing was sent." });
      }
    });
    card.replaceChildren(
      cardHeader(),
      el("h2", { id: "cp-title", text: heading }),
      el("div", { id: "cp-desc", class: "agree" }, ...CatPhishPrivacy.disclosure.map(text => el("p", { text })),
        el("p", null, el("a", { class: "link", href: CatPhishPrivacy.policy, target: "_blank", rel: "noopener noreferrer", text: "Privacy policy" }))),
      el("div", { class: "foot" }, cancel, accept)
    );
    returnFocusOnClose = true;
    openCard();
  }

  function beginInvestigation(data, progress, failed) {
    const target = current;
    if (!target || !stillOpen(target) || cancelJob) return failed("Scan this message again.");
    const id = target.messageId;
    const epoch = consentEpoch;
    try {
      cancelJob = CatPhishPanel.run({ type: "INVESTIGATE", case: data.case, cacheKey: id }, progress, res => {
        cancelJob = null;
        if (epoch !== consentEpoch || !stillOpen(target)) return;
        if (!res?.ok) return failed(res?.error || "Investigation interrupted.");
        const next = { ...res.data, visits: data.visits, local: data.local };
        results.set(id, next);
        setBadgeResult(next);
        renderResultCard(next);
        positionNow();
        ui.card.focus({ preventScroll: true });
        announce("Investigation complete. " + spokenResult(next));
      });
    } catch { failed("Reload this tab to investigate."); }
  }

  function renderResultCard(data) {
    const verdict = VERDICTS[data.verdict] ? data.verdict : "suspicious";
    const { card } = ui;
    if (data.reason) card.setAttribute("aria-describedby", "cp-desc");
    else card.removeAttribute("aria-describedby");

    const nodes = [cardHeader(), el("h2", { id: "cp-title", class: `answer ${verdict}${data.checksOnly ? " checks-only" : ""}`, text: resultLabel(data) })];
    if (data.reason) nodes.push(el("p", { class: "reason", id: "cp-desc", text: data.reason }));

    const guest = data.tier === "anonymous";
    if (data.advice) nodes.push(el("p", { class: "advice", text: data.advice }));

    nodes.push(CatPhishPanel.evidence(data, (progress, failed) => beginInvestigation(data, progress, failed)));
    if (data.plan) {
      nodes.push(...planNodes(data));
    } else {
      // No plan: a server or cached result from before plans existed. The
      // verification step still shows, so no result ever goes without one.
      if (data.nextStep) {
        nodes.push(el("div", { class: "label", text: "What to do" }));
        nodes.push(el("p", { class: "step", text: String(data.nextStep) }));
      }
      nodes.push(...planNodes(data));
    }

    const items = Array.isArray(data.reasonItems) && data.reasonItems.length
      ? data.reasonItems
      : (Array.isArray(data.reasons) ? data.reasons : []).map((r) => ({ title: String(r), detail: "", severity: "info" }));
    const top = items.slice(0, 3);
    if (top.length) {
      nodes.push(el("div", { class: "label", text: verdict === "clean" ? "What we noticed" : "Why" }));
      const list = el("ul");
      for (const item of top) {
        list.append(
          el(
            "li",
            { class: ["bad", "warn", "ok"].includes(item.severity) ? item.severity : "" },
            el(
              "div",
              null,
              el("div", { class: "reason-title", text: String(item.title || "") }),
              item.detail ? el("div", { class: "reason-detail", text: String(item.detail) }) : null
            )
          )
        );
      }
      nodes.push(list);
    }

    const question = CatPhishPanel.ask(data);
    if (question) nodes.push(question);
    nodes.push(CatPhishPanel.rate(data));

    const foot = el("div", { class: "foot" });
    const href = safeHttpUrl(data.reportUrl);
    if (href && !guest) {
      foot.append(el("a", { class: "link", href, target: "_blank", rel: "noopener noreferrer", text: "View scan history →" }));
    }
    const again = el("button", { class: "ghost", type: "button", text: "Scan again" });
    again.addEventListener("click", () => startScan());
    foot.append(again);
    nodes.push(foot);

    const fine = el("p", { class: "fine", text: "A second opinion, not a guarantee." });
    if (data.tier === "anonymous") {
      fine.append(" Sign in for more scans and deeper investigations.");
      fine.append(" ", signInButton("Sign in", "link", false));
    }
    nodes.push(fine);

    card.replaceChildren(...nodes);
    card.scrollTop = 0;
  }

  const ERROR_COPY = {
    auth: { title: "Sign in to scan", action: "signin", fallback: "Sign in free to check this email." },
    // Not an error: a friendly next step, in the website's words.
    // It never says how many scans there are.
    guest_limit: {
      title: "You've used today's guest scans",
      action: "signin",
      button: "Sign in free for more scans",
      message: "Sign in free to keep scanning.",
    },
    busy: { title: "Scanning temporarily unavailable", action: "retry" },
    rate_limit: { title: "Daily scan limit reached", action: "none" },
    offline: { title: "Can't reach CatPhish", action: "retry" },
    server: { title: "The scan didn't finish", action: "retry" },
    too_large: {
      title: "This email is too large to scan",
      action: "none",
      fallback: "Paste the headers and the visible text into the CatPhish website instead.",
    },
    empty: {
      title: "Nothing to scan",
      action: "none",
      fallback: "This message has no sender, subject, text or links that CatPhish can read.",
    },
  };

  // Sign-in opens in a tab next to this one and closes itself when done. With
  // retry, this message is scanned again as soon as the sign-in finishes.
  function signInButton(text, className, retry, started) {
    const button = el("button", { class: className, type: "button", text });
    button.addEventListener("click", (event) => {
      if (!event.isTrusted) return;
      retryAfterSignIn = retry && current ? current.messageId : null;
      try {
        chrome.runtime.sendMessage({ type: "SIGN_IN" }, () => void chrome.runtime.lastError);
      } catch {
        showError({ kind: "server", error: `CatPhish was updated. Reload this ${PROVIDER.name} tab to keep using it.` });
        return;
      }
      if (started) started();
    });
    return button;
  }

  function renderErrorCard(error) {
    const copy = ERROR_COPY[error.kind] || ERROR_COPY.server;
    const { card } = ui;
    card.setAttribute("aria-describedby", "cp-desc");

    const nodes = [cardHeader(), el("h2", { id: "cp-title", text: copy.title })];
    const message = el("p", { class: "message", id: "cp-desc", text: String(copy.message || error.error || copy.fallback || "") });
    nodes.push(message);

    const unlock = CatPhishPanel.when(error.refreshAt);
    if (unlock && error.kind === "rate_limit") {
      nodes.push(el("p", { class: "message", text: CatPhishPanel.sentence(`Your next scan unlocks ${unlock}`) }));
    }

    const foot = el("div", { class: "foot" });
    if (copy.action === "signin") {
      const waiting = el("p", { class: "message", role: "status" });
      nodes.push(waiting);
      foot.append(signInButton(copy.button || "Sign in free", "primary", true, () => {
        waiting.textContent = "Finish signing in in the new tab. CatPhish checks this email again when you're back.";
      }));
    } else if (copy.action === "retry") {
      const retry = el("button", { class: "primary", type: "button", text: "Try again" });
      retry.addEventListener("click", () => startScan());
      foot.append(retry);
    }
    if (foot.childNodes.length) nodes.push(foot);

    card.replaceChildren(...nodes);
    card.scrollTop = 0;
  }

  // ---------------------------------------------------------------------------
  // Card open / close and focus management
  // ---------------------------------------------------------------------------

  function cardOpen() {
    return Boolean(ui && !ui.card.hidden);
  }

  function openCard() {
    if (!ui || !current) return;
    ui.card.hidden = false;
    ui.badge.setAttribute("aria-expanded", "true");
    positionNow();
    ui.card.focus({ preventScroll: true });
    document.addEventListener("pointerdown", onOutsidePointer, true);
    document.addEventListener("keydown", onDocumentKeydown, true);
  }

  function closeCard(restoreFocus) {
    if (!ui || ui.card.hidden) return;
    const focusWasInside = Boolean(ui.shadow.activeElement);
    ui.card.hidden = true;
    ui.badge.setAttribute("aria-expanded", "false");
    document.removeEventListener("pointerdown", onOutsidePointer, true);
    document.removeEventListener("keydown", onDocumentKeydown, true);
    if (restoreFocus && (focusWasInside || returnFocusOnClose)) ui.badge.focus({ preventScroll: true });
    returnFocusOnClose = false;
  }

  function onOutsidePointer(event) {
    if (ui && event.composedPath().includes(ui.host)) return;
    closeCard(false);
  }

  function onDocumentKeydown(event) {
    if (event.key === "Escape" && cardOpen()) {
      event.stopPropagation();
      closeCard(true);
    }
  }

  function focusables() {
    return Array.from(ui.card.querySelectorAll("button, a[href], summary")).filter((n) => !n.disabled);
  }

  function onCardKeydown(event) {
    if (event.key === "Escape") {
      event.preventDefault();
      closeCard(true);
      return;
    }
    if (event.key !== "Tab") return;
    const items = focusables();
    if (!items.length) {
      event.preventDefault();
      return;
    }
    const active = ui.shadow.activeElement;
    const index = items.indexOf(active);
    if (event.shiftKey && (index <= 0)) {
      event.preventDefault();
      items[items.length - 1].focus();
    } else if (!event.shiftKey && (index === -1 || index === items.length - 1)) {
      event.preventDefault();
      items[0].focus();
    }
  }

  // ---------------------------------------------------------------------------
  // Scanning (only ever on a click)
  // ---------------------------------------------------------------------------

  function onBadgeClick() {
    if (!current) return;
    const id = current.messageId;
    if (inflight.has(id)) return;
    if (cardOpen() || results.has(id) || current.error) {
      if (cardOpen()) closeCard(true);
      else {
        returnFocusOnClose = true;
        openCard();
      }
      return;
    }
    startScan();
  }

  function showError(error) {
    current.error = error;
    setBadgeIdle();
    renderErrorCard(error);
    announce(`CatPhish: ${(ERROR_COPY[error.kind] || ERROR_COPY.server).title}`);
    returnFocusOnClose = true;
    openCard();
  }

  // The page can swap out a message before the debounced observer catches up.
  // Never apply an earlier click to another message.
  function stillOpen(target) {
    return current === target && PROVIDER.same(target) &&
      isVisible(target.body) && PROVIDER.findMessage()?.body === target.body;
  }

  async function startScan() {
    if (!current || !ui) return;
    const target = current;
    const id = target.messageId;
    if (inflight.has(id) || cancelJob) return;
    closeCard(false);
    target.error = null;

    const epoch = consentEpoch;
    try {
      const granted = await CatPhishPrivacy.granted();
      const heading = granted ? "" : await CatPhishPrivacy.heading();
      if (epoch !== consentEpoch || !stillOpen(target) || inflight.has(id)) return;
      if (!granted) return askForConsent(target, heading);
    } catch {
      if (stillOpen(target)) showError({ kind: "server", error: `Could not check consent. Reload ${PROVIDER.name} and try again.` });
      return;
    }

    const ctx = extractEmailContext(target.container);
    if (!ctx.sender && !ctx.subject && !ctx.bodySnippet && !ctx.links.length) {
      showError({ kind: "empty" });
      return;
    }
    if (navigator.onLine === false) {
      showError({ kind: "offline", error: "You appear to be offline. Reconnect, then try again." });
      return;
    }
    if (!extensionAlive()) {
      showError({ kind: "server", error: `CatPhish was updated. Reload this ${PROVIDER.name} tab to keep using it.` });
      return;
    }

    inflight.add(id);
    results.delete(id);
    setBadgeScanning();
    announce("CatPhish is checking this email");

    const local = CatPhishPanel.localChecks(ctx.bodySnippet, target.body);
    const status = el("div", { class: "cp-progress", role: "status", text: "Checking this message…" });
    ui.card.removeAttribute("aria-describedby");
    ui.card.replaceChildren(cardHeader(), el("h2", { id: "cp-title", text: "Scan in progress" }), status);
    openCard();
    // In Gmail, send the whole email (headers included, attachment contents
    // emptied) so the server's spam filter can read it. Consent version 4
    // covers this. Anything that goes wrong falls back to the short form.
    if (PROVIDER.key === "gmail" && globalThis.CatPhishOriginal) {
      const stop = new AbortController();
      const timer = setTimeout(() => stop.abort(), 4000);
      ctx.original = await CatPhishOriginal.fetchGmail(target.rawId, stop.signal);
      clearTimeout(timer);
      if (epoch !== consentEpoch || !ui || !stillOpen(target)) {
        inflight.delete(id);
        return;
      }
    }
    const finish = (res) => {
      cancelJob = null;
      if (epoch !== consentEpoch) return;
      inflight.delete(id);
      if (!ui || !stillOpen(target)) return;
      if (res?.ok && res.data) {
        res.data.local = local;
        results.set(id, res.data);
      }
      if (res && res.ok && res.data) {
        current.error = null;
        setBadgeResult(res.data);
        renderResultCard(res.data);
        announce(`CatPhish result: ${spokenResult(res.data)}. ${res.data.advice || ""}`);
        returnFocusOnClose = true;
        openCard();
      } else {
        showError({
          kind: res?.kind || "server",
          error: res?.error || "Something went wrong. Try again in a moment.",
          loginUrl: res?.loginUrl,
          refreshAt: res?.refreshAt,
        });
      }
    };

    try {
      cancelJob = CatPhishPanel.run(
        { type: "SCAN_EMAIL", cacheKey: id, payload: ctx },
        text => { status.textContent = text; schedulePosition(); }, finish
      );
    } catch {
      finish({ ok: false, kind: "server", error: `CatPhish was updated. Reload this ${PROVIDER.name} tab to keep using it.` });
    }
  }

  // A local question to the extension's own session cache. No network.
  async function restoreCachedVerdict(messageId) {
    const epoch = consentEpoch;
    if (!extensionAlive()) return;
    try {
      if (!await CatPhishPrivacy.granted() || epoch !== consentEpoch) return;
      chrome.runtime.sendMessage({ type: "GET_CACHED_VERDICT", cacheKey: messageId }, (res) => {
        if (chrome.runtime.lastError || !res?.data || epoch !== consentEpoch) return;
        if (current && current.messageId === messageId && !inflight.has(messageId) && !results.has(messageId) && ui) {
          results.set(messageId, res.data);
          setBadgeResult(res.data);
          renderResultCard(res.data);
        }
      });
    } catch {
      /* extension reloaded; the badge still works after a page refresh */
    }
  }

  // ---------------------------------------------------------------------------
  // Following the open message
  // ---------------------------------------------------------------------------

  function cancelCurrent() {
    if (cancelJob) cancelJob();
    cancelJob = null;
    inflight.clear();
    results.clear();
    if (ui) ui.card.replaceChildren();
  }

  function attach(found) {
    const sameMessage = current && current.messageId === found.messageId;
    unwatchPosition();
    folded = false;
    drawn = null;
    if (!sameMessage) {
      closeCard(false);
      cancelCurrent();
    } else {
      // A view can be re-rendered while a scan is in progress.
      Object.assign(current, found, { scroller: findScroller(found.body) });
      watchPosition();
      positionNow();
      return;
    }

    current = {
      messageId: found.messageId,
      rawId: found.rawId,
      container: found.container,
      body: found.body,
      scroller: findScroller(found.body),
      error: null,
    };

    if (!ui) ui = buildUi();
    setBadgeIdle();
    restoreCachedVerdict(found.messageId);
    showHost(true);
    watchPosition();
    positionNow();
  }

  function detach() {
    if (!current) return;
    closeCard(false);
    unwatchPosition();
    cancelCurrent();
    current = null;
    showHost(false);
  }

  function remeasure() {
    drawn = null;
    schedulePosition();
  }

  function onResize() {
    folded = false;
    remeasure();
  }

  function onScroll(event) {
    // A box inside the message that scrolls moves its words; the pane only
    // moves the message as a whole.
    if (current && current.body !== event.target && current.body.contains(event.target)) drawn = null;
    schedulePosition();
  }

  // Something shown or hidden around the message can move it without resizing
  // it, and a change inside it can move its words.
  function onLayout(records) {
    const body = current?.body;
    if (body && records.some(({ target }) => body.contains(target) || target.contains(body))) drawn = null;
    schedulePosition();
  }

  function watchPosition() {
    document.addEventListener("scroll", onScroll, { capture: true, passive: true });
    document.addEventListener("load", remeasure, { capture: true, passive: true }); // a late picture
    window.addEventListener("resize", onResize, { passive: true });
    layoutObserver = new MutationObserver(onLayout);
    layoutObserver.observe(document.body, {
      subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ["style", "class", "hidden", "open"],
    });
    if (typeof ResizeObserver === "function") {
      resizeObserver = new ResizeObserver((entries) => {
        if (entries.some((entry) => entry.target === current?.body)) {
          folded = false;
          drawn = null;
        }
        schedulePosition();
      });
      resizeObserver.observe(current.body);
      resizeObserver.observe(ui.card); // Opening a section makes the card taller.
    }
  }

  function unwatchPosition() {
    document.removeEventListener("scroll", onScroll, { capture: true });
    document.removeEventListener("load", remeasure, { capture: true });
    window.removeEventListener("resize", onResize);
    if (layoutObserver) layoutObserver.disconnect();
    layoutObserver = null;
    if (resizeObserver) resizeObserver.disconnect();
    resizeObserver = null;
    if (positionFrame) cancelAnimationFrame(positionFrame);
    positionFrame = 0;
  }

  function schedulePosition() {
    if (!positionFrame) positionFrame = requestAnimationFrame(positionNow);
  }

  // Where the open message's words and clickable things are drawn, measured
  // from its top left corner. Only the message is read, and never a draft.
  function measure(body) {
    const at = body.getBoundingClientRect();
    const boxes = [];
    const add = (rects) => {
      for (const { left, top, right, bottom, width, height } of rects) {
        if (width && height) boxes.push({ left: left - at.left, top: top - at.top, right: right - at.left, bottom: bottom - at.top });
      }
    };
    const range = document.createRange();
    const texts = document.createTreeWalker(body, NodeFilter.SHOW_TEXT);
    for (let node; (node = texts.nextNode());) {
      if (PROVIDER.inCompose(node.parentElement) || !node.nodeValue.trim()) continue;
      range.selectNodeContents(node);
      add(range.getClientRects());
    }
    for (const node of body.querySelectorAll(CLICKABLE)) {
      if (!PROVIDER.inCompose(node)) add(node.getClientRects());
    }
    return boxes;
  }

  // Those of them the reading pane shows now, inside its edges and scrollbar:
  // what is scrolled out of sight is under nothing.
  function inSight(body) {
    const view = {
      left: 0,
      top: 0,
      right: document.documentElement.clientWidth || window.innerWidth,
      bottom: document.documentElement.clientHeight || window.innerHeight,
    };
    const pane = current.scroller;
    if (pane && pane.isConnected) {
      const clip = pane.getBoundingClientRect();
      view.left = Math.max(view.left, clip.left + pane.clientLeft);
      view.right = Math.min(view.right, clip.left + pane.clientLeft + pane.clientWidth);
      view.top = Math.max(view.top, clip.top);
      view.bottom = Math.min(view.bottom, clip.bottom);
    }
    drawn = drawn || measure(body);
    const at = body.getBoundingClientRect();
    const boxes = [];
    for (const box of drawn) {
      const left = Math.max(at.left + box.left, view.left);
      const top = Math.max(at.top + box.top, view.top);
      const right = Math.min(at.left + box.right, view.right);
      const bottom = Math.min(at.top + box.bottom, view.bottom);
      if (right > left && bottom > top) boxes.push({ left, top, right, bottom });
    }
    return { view, boxes };
  }

  function taken(boxes, left, top, right, bottom) {
    return boxes.some((box) => box.left < right && box.right > left && box.top < bottom && box.bottom > top);
  }

  // The badge's own corner (x, y), unless words or links of the message are
  // there. Then it folds into a tab at a side of the reading pane, level with
  // the message, at the nearest height where it lies on none of them. It stays
  // folded while you scroll, so it doesn't flip back and forth.
  function placeBadge(body, x, y, top, bottom) {
    const { view, boxes } = inSight(body);
    const up = ui.mark.hidden ? 0 : MARK_UP;
    const out = ui.mark.hidden ? 0 : MARK_LEFT;
    folded = folded || taken(boxes, x - out, y - up, x + BADGE_SIZE, y + BADGE_SIZE);
    if (!folded) {
      delete ui.badge.dataset.tab;
      return { x, y, width: BADGE_SIZE };
    }
    const tabUp = ui.mark.hidden ? 0 : TAB_MARK_UP;
    const sides = { right: Math.round(view.right) - TAB_WIDTH, left: Math.round(view.left) };
    const min = Math.min(y, Math.round(top));
    const max = Math.max(y, Math.round(bottom) - BADGE_SIZE);
    for (const [side, left] of Object.entries(sides)) {
      for (let step = 0; step <= max - min; step += 4) {
        for (const at of [y - step, y + step]) {
          if (at < min || at > max || taken(boxes, left, at - tabUp, left + TAB_WIDTH, at + BADGE_SIZE)) continue;
          ui.badge.dataset.tab = side;
          return { x: left, y: at, width: TAB_WIDTH };
        }
      }
    }
    ui.badge.dataset.tab = "none"; // no free place: out of the pointer's way, still there for the keyboard
    return { x: sides.right, y, width: TAB_WIDTH };
  }

  // Pin the badge to the bottom-right of the part of the message body that is
  // on screen, so in a long email it rides the bottom edge of the reading pane
  // until the end of the message scrolls into view.
  function positionNow() {
    positionFrame = 0;
    if (!current || !ui) return;
    const body = current.body;
    if (!body.isConnected) {
      scheduleCheck();
      return;
    }
    const rect = body.getBoundingClientRect();
    const viewW = document.documentElement.clientWidth || window.innerWidth;
    const viewH = document.documentElement.clientHeight || window.innerHeight;
    let top = Math.max(rect.top, 0);
    let bottom = Math.min(rect.bottom, viewH);
    let left = Math.max(rect.left, 0);
    let right = Math.min(rect.right, viewW);
    if (current.scroller && current.scroller.isConnected) {
      const clip = current.scroller.getBoundingClientRect();
      top = Math.max(top, clip.top);
      bottom = Math.min(bottom, clip.bottom);
      left = Math.max(left, clip.left);
      right = Math.min(right, clip.right);
    }

    const onScreen = rect.width > 0 && rect.height > 0 && bottom - top > 4 && right - left >= BADGE_SIZE;
    if (!onScreen) {
      closeCard(false);
      ui.badge.hidden = true;
      if (rect.width === 0 && rect.height === 0) scheduleCheck(); // the view was hidden
      return;
    }
    ui.badge.hidden = false;

    const x = Math.round(right - BADGE_SIZE - INSET);
    let y = bottom - BADGE_SIZE - INSET;
    // A short message: keep the badge level with the body instead of above it.
    y = Math.round(Math.max(y, Math.min(rect.top, viewH - BADGE_SIZE - VIEW_MARGIN)));
    const spot = placeBadge(body, x, y, top, bottom);
    ui.badge.style.transform = `translate(${spot.x}px, ${spot.y}px)`;

    if (!ui.card.hidden) {
      const card = ui.card;
      const cardW = card.offsetWidth;
      const cardH = card.offsetHeight;
      const cardX = Math.max(VIEW_MARGIN, Math.min(spot.x + spot.width - cardW, viewW - cardW - VIEW_MARGIN));
      let cardY = spot.y - CARD_GAP - cardH;
      if (cardY < VIEW_MARGIN) {
        // Not enough room above: open below the badge if it fits, else pin to the top.
        const below = spot.y + BADGE_SIZE + CARD_GAP;
        cardY = below + cardH <= viewH - VIEW_MARGIN ? below : VIEW_MARGIN;
      }
      card.style.transform = `translate(${Math.round(cardX)}px, ${Math.round(cardY)}px)`;
    }
  }

  function check() {
    checkTimer = 0;
    if (!extensionAlive()) {
      teardown();
      return;
    }
    const found = PROVIDER.findMessage();
    if (!found) {
      detach();
      return;
    }
    if (current && current.body === found.body && current.messageId === found.messageId) {
      schedulePosition();
      return;
    }
    attach(found);
  }

  function scheduleCheck() {
    if (!checkTimer) checkTimer = setTimeout(check, CHECK_DELAY_MS);
  }

  function connect() {
    if (observer || !document.body) return;
    observer = new MutationObserver(scheduleCheck);
    observer.observe(document.body, { childList: true, subtree: true });
    scheduleCheck();
  }

  function disconnect() {
    if (observer) observer.disconnect();
    observer = null;
    if (checkTimer) clearTimeout(checkTimer);
    checkTimer = 0;
  }

  function onVisibility() {
    if (document.hidden) disconnect();
    else connect();
  }

  // After the extension is reloaded or removed, this copy of the script is
  // orphaned: stop observing and take the badge away.
  function teardown() {
    disconnect();
    detach();
    document.removeEventListener("visibilitychange", onVisibility);
    window.removeEventListener("hashchange", scheduleCheck);
    window.removeEventListener("popstate", scheduleCheck);
    if (ui) ui.host.remove();
    ui = null;
  }

  // Sent by the extension when a sign-in started from this card finishes.
  chrome.runtime.onMessage.addListener((message, sender) => {
    if (sender.id !== chrome.runtime.id || message?.type !== "CATPHISH_SIGNED_IN") return;
    const waiting = retryAfterSignIn;
    retryAfterSignIn = null;
    if (waiting && current && current.messageId === waiting && ui && !inflight.has(waiting)) startScan();
  });

  document.addEventListener("visibilitychange", onVisibility);
  window.addEventListener("hashchange", scheduleCheck);
  window.addEventListener("popstate", scheduleCheck);
  if (!document.hidden) connect();
})();

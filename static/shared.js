/* Shared chrome: announcement bar, navbar, theme toggle, session helpers. */

// Both are on the button, and theme.css shows the one for the colours in use.
// Drawn, not typed: iPhones show "☀" as a yellow colour emoji.
const THEME_ICONS = '<svg class="sun" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>'
  + '<svg class="moon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5Z"/></svg>';

// Change this with each new announcement, so people who closed the last
// one still see the next.
const BANNER_ID = "deep-investigation";

const CatPhish = {
  // Match the extension button and setup instructions to the current browser.
  async extensionStore() {
    const ua = navigator.userAgent;
    const firefox = /Firefox\//.test(ua);
    const chromium = /Chrome\//.test(ua) && !/OPR\//.test(ua);
    const safari = /Safari\//.test(ua) && !/Chrome\/|Chromium\//.test(ua);
    let name = firefox ? "Firefox" : /Edg\//.test(ua) ? "Edge" : "Chrome";
    if (navigator.brave?.isBrave) {
      try { if (await navigator.brave.isBrave()) name = "Brave"; } catch { /* Chrome store fallback */ }
    }
    const cfg = await fetch("/api/config").then(r => r.json()).catch(() => null);
    const links = cfg?.extension_links || {};
    const current = firefox ? links.firefox : chromium ? links.chrome : "";
    const where = firefox || (chromium && !/Vivaldi\//.test(ua)) ? name : safari ? "Chrome or Firefox" : "your browser";
    return { name, current, where, links };
  },

  esc(s) {
    return (s ?? "").toString()
      .replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  },

  /* Words people read for a stored verdict. The server sends
     verdict_label with every result and history row; this map is the
     fallback for anything older. Same strings as threadline/playbooks.py
     VERDICT_LABELS. Never "clean": no automated check can promise a message
     is safe. */
  verdictLabels: {
    "MALICIOUS": "Likely scam",
    "SUSPICIOUS": "Be careful",
    "LIKELY CLEAN": "Nothing found",
  },
  verdictLabel(verdict) {
    return this.verdictLabels[String(verdict || "").toUpperCase()]
      || this.verdictLabels["SUSPICIOUS"];
  },

  /* bad, warn or ok for a scan result or a history row. The outcome decides;
     the server always sends a score inside that outcome's band. */
  tone(c) {
    // "Nothing found by our checks": no AI review, so never the green.
    if (c && (c.tone === "neutral" || (c.outcome && c.outcome.tone === "neutral"))) return "neutral";
    const key = (c && c.outcome && c.outcome.key) || (c && c.outcome);
    const byOutcome = { likely_scam: "bad", cant_confirm: "warn", nothing_found: "ok" };
    if (Object.hasOwn(byOutcome, key)) return byOutcome[key];
    return { "MALICIOUS": "bad", "LIKELY CLEAN": "ok" }[c && c.verdict] || "warn";
  },

  /* What ran, what didn't and who received what. The server builds both lists
     from the scan itself (threadline/outcome.py). All text escaped. */
  checksHtml(c) {
    const e = (v) => this.esc(v);
    const marks = { done: ["✓", "Done"], hit: ["✕", "Warning sign"],
                    skipped: ["–", "Skipped"], failed: ["!", "Didn't work"] };
    const checks = Array.isArray(c.checks) ? c.checks : [];
    const sent = Array.isArray(c.left_device) ? c.left_device : [];
    return (checks.length ? `<h3>What we checked</h3><ul class="check-list">${checks.map(k => {
      const status = Object.hasOwn(marks, k.status) ? k.status : "skipped";
      return `<li class="${status}"><i role="img" aria-label="${marks[status][1]}">${marks[status][0]}</i>`
        + `<b>${e(k.name)}</b><span>${e(k.detail)}</span></li>`;
    }).join("")}</ul>` : "")
      + (sent.length ? `<h3>What left your device</h3><ul class="sent-list">${sent.map(s =>
        `<li><b>${e(s.to)}</b><span>${e(s.what)}</span></li>`).join("")}</ul>` : "");
  },

  /* What was copied: {text, html, picture}. Call this first after a tap, or
     the phone refuses, which it also does by throwing. */
  async readCopied() {
    let text = "", html = "", picture = null;
    for (const item of await navigator.clipboard.read()) {
      const type = item.types.find(t => /^image\/(png|jpeg|webp|gif)$/.test(t));
      if (item.types.includes("text/plain")) text += await (await item.getType("text/plain")).text();
      else if (type) picture = await item.getType(type);
      if (item.types.includes("text/html")) html += await (await item.getType("text/html")).text();
    }
    return { text: text.trim(), html, picture };
  },

  /* A message on its way from the home page's two buttons to the scan page.
     It waits in this browser's own store, where only our pages can read it.
     The scan page takes it and deletes it at once, and after a minute it no
     longer counts. A private window of Safari forgets its caches between two
     pages, and can't keep a picture as a file, only as bytes. */
  asked: {
    /* Lets `use` ask one thing of the store and gives the answer. A browser that
       has none yet only gets one to `keep` something in. Throws when the browser
       keeps nothing, has no room, or doesn't answer. */
    async open(use, keep = false) {
      const answer = new Promise((done, fail) => {
        const opening = indexedDB.open("asked-message", 1);
        let none = false;
        opening.onupgradeneeded = () => {
          if (keep) opening.result.createObjectStore("messages");
          else { none = true; opening.transaction.abort(); }
        };
        opening.onerror = (e) => { e.preventDefault(); none ? done(null) : fail(opening.error); };
        opening.onsuccess = () => {
          const store = opening.result;
          try {
            const work = store.transaction("messages", "readwrite"), asked = use(work.objectStore("messages"));
            work.oncomplete = () => { store.close(); done(asked.result); };
            work.onabort = () => { store.close(); fail(work.error); };
          } catch (e) { store.close(); fail(e); }
        };
      });
      return Promise.race([answer, new Promise((_, fail) => setTimeout(fail, 3000, new Error("no answer")))]);
    },

    async leave(copied, picture) {
      const bytes = picture ? await picture.arrayBuffer() : null;
      await this.open((messages) => {
        messages.clear();
        return messages.put({ copied, bytes, type: picture ? picture.type : "", at: Date.now() }, "message");
      }, true);
    },

    /* {copied, picture}, or null when nothing fresh is waiting. */
    async take() {
      try {
        const message = await this.open((messages) => {
          const waiting = messages.get("message");
          messages.clear();
          return waiting;
        });
        const age = message ? Date.now() - message.at : -1;
        // Below zero when the clock was set back in the meantime.
        if (!(age >= 0 && age <= 60_000)) return null;
        return { copied: message.copied, picture: message.bytes ? new Blob([message.bytes], { type: message.type }) : null };
      } catch { return null; }
    },

    async drop() {
      try { await this.open((messages) => messages.clear()); } catch { /* it kept nothing */ }
    },
  },

  /* Shown where the daily AI scans run out. */
  makerNote: "Hi, I'm Salman. I build CatPhish and keep it running, and it's free for everyone. "
    + "Did it get one wrong? Tell me at catphish.support@gmail.com and I'll look into it. "
    + "Need more AI scans? Add your own AI key on the website and scan as much as your key allows.",

  /* The action plan under a verdict (server: threadline/playbooks.py).
     The first three parts are always visible; "if you already clicked"
     is collapsed but labelled so it's easy to find. All text escaped. */
  planHtml(plan) {
    if (!plan || typeof plan !== "object") return "";
    const e = (v) => this.esc(v);
    const h = plan.headings || {};
    const list = (items, tag) => (Array.isArray(items) && items.length)
      ? `<${tag}>${items.map(i => `<li>${e(i)}</li>`).join("")}</${tag}>` : "";
    const contacts = Array.isArray(plan.contacts) ? plan.contacts : [];
    return `
      <div class="plan-verify" role="note"><b>Check safely:</b> ${e(plan.verify)}</div>
      <div class="plan-grid">
        <section class="plan-part plan-wants">
          <h3>${e(h.wants || "What this message wants you to do")}</h3>
          <p>${e(plan.wants)}</p>
        </section>
        <section class="plan-part plan-next">
          <h3>${e(h.next_steps || "What to do in the next 5 minutes")}</h3>
          ${list(plan.next_steps, "ol")}
        </section>
        <section class="plan-part plan-dont">
          <h3>${e(h.dont || "What NOT to do")}</h3>
          ${list(plan.dont, "ul")}
        </section>
      </div>
      <details class="plan-clicked">
        <summary>${e(h.if_clicked || "If you already clicked, replied or paid")}</summary>
        ${list(plan.if_clicked, "ol")}
      </details>
      ${contacts.length ? `
      <section class="plan-contacts">
        <h3>${e(h.contacts || "Who to contact")}</h3>
        <ul>${contacts.map(c => `<li><b>${e(c.who)}:</b> ${e(c.how)}</li>`).join("")}</ul>
      </section>` : ""}`;
  },

  /* The mark is the favicon itself (a symmetrical monoline lynx head),
     loaded as an image rather than inlined. One file means the
     navbar, the browser tab and the phone mock-ups can never drift into
     different marks. alt is empty because the wordmark
     beside it already says "CatPhish" to a screen reader. */
  get logo() {
    // The address the page gives its icon, so the browser fetches it once.
    const icon = document.querySelector('link[rel="icon"][type="image/svg+xml"]')?.getAttribute("href")
      || "/static/favicon.svg?v=20261224";
    return `<img class="brand-mark" src="${this.esc(icon)}" alt="" width="34" height="34">`;
  },

  icon: {
    email: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px;margin-right:3px;"><rect x="2" y="4.5" width="20" height="15" rx="2"/><path d="M3 6.5 L12 13 L21 6.5"/></svg>`,
    sms: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px;margin-right:3px;"><path d="M3 4.5 H21 V16 H9 L4.5 20 V16 H3 Z"/></svg>`,
  },

  theme: {
    // Dark by default (the redesign is built dark-first). Anyone
    // who already picked light keeps it: the stored choice still wins.
    get() {
      // A browser that keeps nothing still has the colours picked on this page.
      try { return localStorage.getItem("catphish-theme") || "dark"; }
      catch { return document.documentElement.dataset.theme || "dark"; }
    },
    set(mode) {
      try { localStorage.setItem("catphish-theme", mode); } catch { /* private mode */ }
      document.documentElement.dataset.theme = mode;
    },
    toggle() { this.set(document.documentElement.dataset.theme === "dark" ? "light" : "dark"); },
  },

  async me() {
    try {
      const r = await fetch("/api/me");
      return (await r.json()).user;
    } catch { return null; }
  },

  /* Trust or block a sender, or take it off its list (list ""). Resolves to
     {sender, list, was}; `was` is what Undo puts back. */
  async markSender(sender, kind, list) {
    let r, data = {};
    try {
      r = await fetch("/api/senders", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sender, kind, list }),
      });
      data = await r.json();
    } catch { /* No whole answer arrived: handled below. */ }
    if (r && r.ok && data.sender) return data;
    throw new Error(typeof data.detail === "string" ? data.detail
      : "We couldn't save that. Please try again.");
  },

  async logout() {
    await fetch("/api/logout", { method: "POST" });
    location.href = "/";
  },

  dismissBanner() {
    try { localStorage.setItem("catphish-banner", BANNER_ID); } catch { /* closed until the next page */ }
    const el = document.querySelector(".announce");
    if (el) el.remove();
  },

  /* Renders the announcement bar + navbar into #topbar. `active` = current
     path. `opts.overlay` lays the bar transparently over whatever comes
     next (the landing page's illustration) instead of on its own strip.
     The bar is there at once, and only its links wait for the answer to who is
     signed in. Our server sends the front page's bar (static/index.html) along
     with every page, so it is drawn here only when that one is missing. */
  async topbar(active, opts = {}) {
    const bar = document.getElementById("topbar");
    if (!bar.querySelector(".navbar")) {
      bar.innerHTML = this.header(active, opts.overlay);
      bar.querySelector(".navbar").classList.add("asking");
    }
    for (const a of bar.querySelectorAll(".nav-links a")) {
      if (a.getAttribute("href") === active) { a.className = "active"; a.setAttribute("aria-current", "page"); }
    }
    const press = (button, act) => { const b = bar.querySelector(button); if (b) b.onclick = act; };
    press(".dismiss", () => this.dismissBanner());
    press(".theme-toggle", () => this.theme.toggle());
    this.theme.set(this.theme.get());

    const user = await this.me();
    const { links, account } = this.menu(active, user);
    const signedIn = !!bar.querySelector(".sign-out");
    if (user || signedIn) {
      bar.querySelector(".nav-links").innerHTML = links;
      bar.querySelectorAll(".nav-right > :is(.text-link, .welcome, .sign-out)").forEach(el => el.remove());
      bar.querySelector(".nav-right").insertAdjacentHTML("afterbegin", account);
    }
    press(".sign-out", () => this.logout());
    bar.querySelector(".navbar").classList.remove("asking");
    return user;
  },

  /* The links and the account part of the bar, for this person. */
  menu(active, user) {
    const link = (href, label) =>
      `<a href="${href}"${active === href ? ' class="active" aria-current="page"' : ""}>${label}</a>`;
    if (user) {
      return {
        links: link("/dashboard", "Dashboard") + link("/scan", "Scanner") + link("/history", "Case History"),
        account: `<span class="welcome">Hi, <b>${this.esc(user.name)}</b></span>
            <button class="btn outline pill sign-out">Sign out</button>`,
      };
    }
    return {
      links: link("/#checks", "How it works") + link("/research", "Research") + link("/#trust", "Privacy") + link("/faq", "FAQ"),
      // The right side is a single quiet "Sign in"; the big
      // call to action lives in the hero and the floating pill instead.
      account: `<a href="/login" class="text-link">Sign in</a>`,
    };
  },

  /* The whole bar for somebody who isn't signed in. */
  header(active, overlay) {
    let closed = "";
    try { closed = localStorage.getItem("catphish-banner"); } catch { /* it keeps nothing */ }
    const banner = closed === BANNER_ID ? "" : `
      <div class="announce" data-news="${BANNER_ID}">
        <span class="announce-long">New: <a href="/scan">Deep Investigation</a>. An AI agent follows the links, opens them in a safe sandbox and digs into the scam for you.</span>
        <span class="announce-short">New: an <a href="/scan">AI agent</a> that digs into scams for you.</span>
        <button class="dismiss" aria-label="Dismiss">✕</button>
      </div>`;
    const { links, account } = this.menu(active, null);
    return `${banner}
      <div class="navbar${overlay ? " overlay" : ""}">
        <div class="nav-inner">
          <nav class="nav-links" aria-label="Main menu">${links}</nav>
          <a class="brand" href="/" aria-label="CatPhish home">
            ${this.logo}
            <!-- "Phish" carries the accent colour: the eye lands on the
                 security word, not the cat, which is what stops the name
                 reading as a dating-scam tool. -->
            <span class="brand-name">Cat<span class="tld">Phish</span></span>
          </a>
          <div class="nav-right">
            ${account}
            <button class="theme-toggle" title="Switch between dark and light"
                    aria-label="Switch between dark and light">${THEME_ICONS}</button>
          </div>
        </div>
      </div>`;
  },
};

/* On Android, CatPhish can be added to the phone and then shows up in the
   Share menu (static/sw.js). Other systems don't offer websites that, so
   they get no manifest and no worker. The browser's install prompt is held
   here for the buttons on the scan and FAQ pages. */
if (/Android/i.test(navigator.userAgent) && "serviceWorker" in navigator) {
  const manifest = document.createElement("link");
  manifest.rel = "manifest";
  manifest.href = "/manifest.webmanifest";
  document.head.appendChild(manifest);
  navigator.serviceWorker.register("/sw.js").catch(() => {});
  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    CatPhish.installPrompt = e;
    document.dispatchEvent(new Event("catphish:installable"));
  });
}

/* A message whose scan page never opened, because the connection was lost on
   the way, must not stay in this browser. The next page of ours that opens
   throws it away; the scan page does so itself. */
if (location.pathname !== "/scan") {
  const tidy = async () => {
    await CatPhish.asked.drop();
    try { await caches.delete("shared-message"); } catch { /* it kept nothing */ }   // see sw.js
  };
  tidy();
  window.addEventListener("pageshow", (e) => { if (e.persisted) tidy(); });
}

/* Apply saved theme as early as this script runs. Each page's <html> tag
   also says data-theme="dark", so the default paints correctly even
   before this line executes. */
document.documentElement.dataset.theme = CatPhish.theme.get();

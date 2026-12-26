// The pane behind "Check this email" in Outlook.
//
// - Nothing of the email is read before the tap, and nothing is sent.
// - One tap reads the open email once and sends it once, to /api/scan. The
//   server gets what the browser extension sends it from Outlook: the sender,
//   Reply-To, the subject, the first 2,000 visible characters and up to 25 links.
// - It only reads. It never opens, writes or changes an email.
// - Nothing is kept on the device. The answer goes on the page as plain text.
(() => {
  "use strict";

  const MAX_TEXT = 2000;
  const MAX_LINKS = 25;
  const OUTLOOK_MS = 15000;     // how long Outlook gets to answer
  const HEADERS_MS = 5000;
  const SCAN_MS = 150000;       // longer than our server's own waiting line and time limits
  const RESULTS = ["likely_scam", "cant_confirm", "nothing_found"];
  const NO_RESULT = "There is no result for this email. Until you know more, don't click its links, don't reply and don't pay.";
  const PROBLEMS = {
    offline: ["You're offline", "Connect to the internet, then try again."],
    busy: ["CatPhish is busy", "Wait a minute, then try again."],
    used_up: ["You've used today's checks", "You can check more tomorrow."],
    too_big: ["This email is too large for us", "Copy the part you're unsure about and check it on the CatPhish website."],
    empty: ["There is nothing to check here", "We found no sender, subject, words or links in this email."],
    not_email: ["This isn't an email you received", "Open one from your inbox, then try again."],
    no_outlook: ["We couldn't reach Outlook", "Close this and open it again from an email."],
    unread: ["Outlook didn't give us this email", "Close this, open the email again and try once more."],
    late: ["This is taking too long", "Wait a minute, then try again."],
    unfinished: ["We couldn't finish the check", "Something went wrong on our side. Try again in a minute."],
  };

  const button = document.getElementById("check");
  const out = document.getElementById("out");
  let checking = false;

  // Outlook wants to hear that the page has loaded. This reads nothing.
  const started = typeof Office === "undefined" ? null : Office.onReady();

  class Problem extends Error {
    constructor(kind, note) { super(kind); this.kind = kind; this.note = note; }
  }

  // ---- reading the open email, after the tap ------------------------------

  /** What Outlook hands to a callback, or null when it fails or stays silent. */
  function given(ask, wait) {
    return new Promise((resolve) => {
      const timer = setTimeout(() => resolve(null), wait);
      const done = (value) => { clearTimeout(timer); resolve(value); };
      try {
        ask((result) => done(result.status === Office.AsyncResultStatus.Succeeded && typeof result.value === "string"
          ? result.value : null));
      } catch { done(null); }
    });
  }

  async function readEmail() {
    const inTime = await Promise.race([started, new Promise((resolve) => setTimeout(resolve, OUTLOOK_MS, null))])
      .catch(() => null);
    const mailbox = inTime && Office.context && Office.context.mailbox;
    if (!mailbox) throw new Problem("no_outlook");
    const item = mailbox.item;
    // While somebody writes an email, its subject isn't plain text.
    if (!item || item.itemType !== Office.MailboxEnums.ItemType.Message || typeof item.subject !== "string") {
      throw new Problem("not_email");
    }
    const [seen, replyTo] = await Promise.all([readBody(item), readReplyTo(item)]);
    return { sender: senderOf(item.from), replyTo, subject: item.subject, ...seen };
  }

  function senderOf(from) {
    const address = String((from && from.emailAddress) || "").trim();
    // A name with an address in <> could pass for the real address.
    const name = String((from && from.displayName) || "").replace(/[<>"]/g, "").trim();
    return address && name && name !== address ? `${name} <${address}>` : address || name;
  }

  /** Only newer Outlooks on a computer can say. The other headers stay here. */
  async function readReplyTo(item) {
    if (!Office.context.requirements.isSetSupported("Mailbox", "1.8")) return "";
    const headers = await given((done) => item.getAllInternetHeadersAsync(done), HEADERS_MS);
    const found = /^Reply-To:(.*)$/im.exec((headers || "").replace(/\r\n?/g, "\n").replace(/\n[ \t]+/g, " "));
    return found ? found[1].trim() : "";
  }

  async function readBody(item) {
    const html = await given((done) => item.body.getAsync(Office.CoercionType.Html, done), OUTLOOK_MS);
    if (html !== null) return look(html);
    const text = await given((done) => item.body.getAsync(Office.CoercionType.Text, done), OUTLOOK_MS);
    if (text === null) throw new Problem("unread");
    return { text: cut(text.trim(), MAX_TEXT), links: [] };
  }

  /** The words and links a person sees. The email is laid out in a frame nobody
   *  sees, because its own styles say what is hidden. Its scripts are off there,
   *  and nothing it points to is loaded: what its styles point to is stopped by
   *  this page's Content-Security-Policy, which the frame shares. */
  function look(html) {
    const email = new DOMParser().parseFromString(html, "text/html");
    email.querySelectorAll("script, noscript, template, link, meta, base, iframe, frame, object, embed")
      .forEach((node) => node.remove());
    email.querySelectorAll("[src], [srcset], [background], [poster]").forEach((node) => {
      ["src", "srcset", "background", "poster"].forEach((name) => node.removeAttribute(name));
    });
    const targets = new Map([...email.querySelectorAll("a[href]")].map((link) => [link, link.getAttribute("href")]));
    email.querySelectorAll("*").forEach((node) => {
      ["href", "xlink:href"].forEach((name) => node.removeAttribute(name));
    });

    const frame = document.createElement("iframe");
    frame.setAttribute("sandbox", "allow-same-origin");
    frame.setAttribute("aria-hidden", "true");
    frame.tabIndex = -1;
    // As wide as an email is on this device, so the right parts of it show.
    frame.width = String(Math.min(window.screen.width, 800));
    frame.height = "600";
    frame.style.cssText = "position:fixed;left:-9999px;top:0;border:0;";
    document.body.append(frame);
    try {
      const inside = frame.contentDocument;
      inside.replaceChild(inside.adoptNode(email.documentElement), inside.documentElement);
      const links = [...targets].filter(([link]) => shows(link)).map(([, target]) => webAddress(target)).filter(Boolean);
      return {
        text: cut(inside.body.innerText.trim(), MAX_TEXT),
        links: [...new Set(links)].slice(0, MAX_LINKS),
      };
    } finally {
      frame.remove();
    }
  }

  /** The first `most` letters, never half of one: an emoji is two halves in JavaScript. */
  function cut(text, most) {
    const letters = Array.from(text);
    return letters.length > most ? letters.slice(0, most).join("") : text;
  }

  function shows(node) {
    // Measured first: Safari only knows what shows once it has laid the email out.
    const box = node.getBoundingClientRect();
    if (typeof node.checkVisibility === "function" && !node.checkVisibility()) return false;
    return box.width > 0 && box.height > 0;
  }

  function webAddress(target) {
    try {
      const url = new URL(target.trim());
      return /^https?:$/.test(url.protocol) ? url.href : "";
    } catch { return ""; }
  }

  // ---- asking CatPhish ----------------------------------------------------

  /** The same request the browser extension makes for an email in Outlook
   *  (buildScanRequest in extension/background/service-worker.js). */
  function requestFor(email) {
    // A name or a subject can't add a second, made-up header.
    const header = (value) => cut(value.trim(), 512).replace(/[\r\n]+/g, " ");
    const lines = [];
    if (email.sender) lines.push(`From: ${header(email.sender)}`);
    if (email.replyTo) lines.push(`Reply-To: ${header(email.replyTo)}`);
    if (email.subject) lines.push(`Subject: ${header(email.subject)}`);
    const kind = lines.length ? "email" : "sms";
    if (lines.length) lines.push("");
    if (email.text) lines.push(email.text);
    const links = email.links.filter((url) => !email.text.includes(url) && url.length <= 4096);
    if (links.length) {
      if (email.text) lines.push("");
      lines.push(...links);
    }
    return { raw: lines.join("\n").trim(), kind, offline: false };
  }

  async function ask(email) {
    const request = requestFor(email);
    if (!request.raw) throw new Problem("empty");
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), SCAN_MS);
    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        // Without cookies this is a guest's check, which never goes into a history.
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-CatPhish-Guest-AI": "2" },
        body: JSON.stringify(request),
        signal: stop.signal,
      });
      const reply = await response.json().catch(() => null);
      if (!response.ok) throw refused(response.status, reply && reply.detail);
      if (!reply || !reply.outcome || !RESULTS.includes(reply.outcome.key) || !plain(reply.outcome.label)) {
        throw new Problem(stop.signal.aborted ? "late" : "unfinished");
      }
      return reply;
    } catch (error) {
      if (error instanceof Problem) throw error;
      throw new Problem(stop.signal.aborted ? "late" : navigator.onLine === false ? "offline" : "unfinished");
    } finally {
      clearTimeout(timer);
    }
  }

  function refused(status, detail) {
    if (status === 429 && detail && detail.needs_auth) return new Problem("used_up", unlocks(detail.refresh_at));
    if (status === 429 || status === 503) return new Problem("busy");
    if (status === 413) return new Problem("too_big");
    if (status === 400) return new Problem("empty");
    return new Problem("unfinished");
  }

  function unlocks(at) {
    const when = new Date(at || NaN);
    if (Number.isNaN(when.getTime())) return "";
    const day = when.toDateString() === new Date().toDateString() ? "" : "tomorrow ";
    return `You can check more ${day}after ${when.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}.`;
  }

  // ---- showing the answer -------------------------------------------------

  /** One line of plain text. An address in it is written so it can't be tapped. */
  function plain(value, most = 600) {
    const text = (typeof value === "string" ? value : "").replace(/[\p{Cc}\p{Cf}\p{Co}\p{Cs}]/gu, " ").replace(/\s+/g, " ").trim()
      .replace(/\bhttp(?=s?:)/gi, "hxxp")
      .replace(/([\p{L}\p{N}])@(?=[\p{L}\p{N}])/gu, "$1[at]")
      .replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, "$1[.]$2[.]$3[.]$4")
      .replace(/([\p{L}\p{N}_-])\.(?=\p{L}[\p{L}\p{N}-])/gu, "$1[.]")
      .replace("Phishing[.]Database", "Phishing.Database");     // a list we name, not a site
    return Array.from(text).length > most ? `${cut(text, most - 3).trimEnd()}...` : text;
  }

  function add(parent, tag, text, className) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text) node.textContent = text;
    parent.append(node);
    return node;
  }

  function show(title, className) {
    out.replaceChildren();
    const heading = add(out, "h1", title, className);
    heading.tabIndex = -1;
    return heading;
  }

  /** The heaviest warning signs, or what the checks that ran have to say. */
  function reasonsIn(reply) {
    const list = (value) => (Array.isArray(value) ? value.filter(Boolean) : []);
    const signs = list(reply.findings).filter((sign) => sign.severity === "bad" || sign.severity === "warn")
      .sort((a, b) => (Number(b.weight) || 0) - (Number(a.weight) || 0));
    const found = signs.length ? signs.map((sign) => [sign.title, sign.detail])
      : list(reply.checks).filter((check) => check.status === "done").map((check) => [check.name, check.detail]);
    return { heading: signs.length ? "Why" : "What we noticed",
      items: found.map(([title, detail]) => [plain(title), plain(detail, 220)]).filter(([title]) => title).slice(0, 3) };
  }

  function stepsIn(reply) {
    const plan = reply.outcome.key === "nothing_found" ? null : reply.action_plan && reply.action_plan.next_steps;
    const steps = (Array.isArray(plan) ? plan : []).map((step) => plain(step)).filter(Boolean);
    return steps.length ? steps : [plain(reply.verification_step)].filter(Boolean);
  }

  function showAnswer(subject, reply) {
    const { label, tone, advice } = reply.outcome;
    const heading = show(plain(label), ["bad", "warn", "ok"].includes(tone) ? tone : "");
    // The website lists every check under its answer. This pane doesn't.
    add(out, "p", plain(String(advice || "").replace(", and they're listed below", "")));
    add(out, "p", `Email checked: ${plain(subject, 120) || "(no subject)"}`, "about");
    const reasons = reasonsIn(reply);
    if (reasons.items.length) {
      add(out, "h2", reasons.heading);
      const list = add(out, "ul");
      reasons.items.forEach(([title, detail]) => {
        const line = add(list, "li");
        add(line, "strong", title);
        if (detail && detail !== title) add(line, "span", detail);
      });
    }
    const steps = stepsIn(reply);
    if (steps.length) {
      add(out, "h2", "What to do now");
      const list = steps.length > 1 ? add(out, "ol") : out;
      steps.forEach((step) => add(list, steps.length > 1 ? "li" : "p", step));
    }
    add(out, "p", "We read the start of this email and its links, not attached files. A second opinion, not a guarantee.", "fine");
    heading.focus();
    button.textContent = "Check again";
  }

  function showProblem(kind, note) {
    const [title, help] = PROBLEMS[kind] || PROBLEMS.unfinished;
    const heading = show(title);
    add(out, "p", note || help);
    add(out, "p", NO_RESULT);
    heading.focus();
    button.textContent = "Try again";
  }

  async function check() {
    if (checking) return;
    checking = true;
    button.disabled = true;
    show("Checking this email");
    add(out, "p", "This can take a minute.");
    try {
      if (navigator.onLine === false) throw new Problem("offline");
      const email = await readEmail();
      showAnswer(email.subject, await ask(email));
    } catch (error) {
      showProblem(error.kind, error.note);
    } finally {
      checking = false;
      button.disabled = false;
    }
  }

  button.addEventListener("click", check);
})();

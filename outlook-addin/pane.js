// The pane behind "Check this email" in Outlook.
//
// - Nothing of the email is read before the tap, and nothing is sent.
// - One tap reads the open email once and sends it once, to CatPhish. The whole
//   email goes as it arrived. When it is very large, or Outlook doesn't give it,
//   its headers and its words go as Outlook gave them, without the attached files,
//   and the answer says so.
// - The email is never put on the page, so nothing in it can load or run.
// - It only reads. It never opens, writes or changes an email.
// - Nothing is kept on the device. The answer goes on the page as plain text.
(() => {
  "use strict";

  const MOST = 1500000;         // bytes. The most CatPhish takes for one email
  const OUTLOOK_MS = 15000;     // how long Outlook gets to answer
  const SCAN_MS = 150000;       // longer than our server's own waiting line and time limits
  // Characters that show nothing. Not all of them count as spaces in JavaScript.
  const BLANK = "\\s\\p{Default_Ignorable_Code_Point}\\u2800";
  // This knows what is one letter on the screen, in any language. An older browser doesn't have it.
  const letterCutter = typeof Intl.Segmenter === "function" ? new Intl.Segmenter(undefined, { granularity: "grapheme" }) : null;
  const NOTES = {
    no_files: "This email is very large, so we only read its words. We didn't look at its attached files or pictures.",
    words: "Outlook only gave us the words of this email. We didn't look at its attached files or pictures.",
    part: "Outlook only gave us a part of this email, so some checks couldn't run.",
  };
  // Our line before the AI's words under a result that warns (threadline/ai.py). It has room
  // of its own, so the words keep all of theirs.
  const AI_NOTE = "Go by the result. These are the AI review's own words.";
  const TONES = ["bad", "warn", "ok", "neutral"];
  const NO_RESULT = "There is no result for this email. Until you know more, don't click its links, don't reply and don't pay.";
  const PROBLEMS = {
    offline: ["You're offline", "Connect to the internet, then try again."],
    busy: ["CatPhish is busy", "Wait a minute, then try again."],
    used_up: ["You've used today's checks", "You can check more tomorrow."],
    too_big: ["This email is too large for us", "Copy the part you're unsure about and check it on the CatPhish website."],
    empty: ["There is nothing to check here", "This email has no text we can read."],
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

  /** The open email, or its pieces, as it goes to CatPhish. `note` says what was left out (NOTES). */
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
    const subject = item.subject;
    const file = knows("1.14") ? await given((done) => item.getAsFileAsync(done), OUTLOOK_MS) : null;
    const { bytes, large } = decoded(file || "");
    if (bytes) return { subject, raw: bytes, note: "" };

    // An email has one body. Outlook gives all of it as a page, and as text only if that fails.
    const [headers, html] = await Promise.all([
      knows("1.8") ? given((done) => item.getAllInternetHeadersAsync(done), OUTLOOK_MS) : null,
      given((done) => item.body.getAsync(Office.CoercionType.Html, done), OUTLOOK_MS),
    ]);
    const words = shows(html || "") ? { html }
      : { text: await given((done) => item.body.getAsync(Office.CoercionType.Text, done), OUTLOOK_MS) };
    if (html === null && words.text === null) throw new Problem("unread");
    if (!words.html && !shows(words.text || "")) throw new Problem("empty");
    const { displayName: name, emailAddress: address } = item.from || {};
    // The server puts them together, so what is a header and what isn't is decided in one place.
    const raw = new TextEncoder().encode(JSON.stringify({ headers, name, address, subject, ...words }));
    if (raw.length > MOST) throw new Problem("too_big");
    const note = !/^(?!content-|mime-)[!-9;-~]+[ \t]*:/im.test(headers || "") ? "part" : large ? "no_files" : "words";
    return { subject, raw, note };
  }

  /** Can this Outlook do what came with this version of Microsoft's list? */
  function knows(version) {
    return Office.context.requirements.isSetSupported("Mailbox", version);
  }

  /** The email in the file Outlook made of it, or that it is too large to send whole. */
  function decoded(file) {
    const packed = file.replace(/\s+/g, "");
    // Anything but Base64, or nothing that shows: then its parts are read instead.
    const letters = packed.replace(/={1,2}$/, "");
    if (/[^A-Za-z0-9+/]/.test(letters) || letters.length % 4 === 1 || letters !== packed && packed.length % 4) return {};
    if (letters.length * 3 / 4 >= MOST + 1) return { large: true };
    const bytes = Uint8Array.from(atob(packed), (letter) => letter.charCodeAt(0));
    return shows(new TextDecoder().decode(bytes)) ? { bytes } : {};
  }

  /** Is there anything in this text but empty space? */
  function shows(text) { return new RegExp(`[^${BLANK}\\p{Cc}]`, "u").test(text); }

  // ---- asking CatPhish ----------------------------------------------------

  async function ask({ raw, note }) {
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), SCAN_MS);
    try {
      const response = await fetch("/outlook/check", {
        method: "POST",
        // Without cookies this is a guest's check, which never goes into a history.
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        headers: { Accept: "application/json", "X-CatPhish-Guest-AI": "2", "Content-Type": note ? "application/json" : "message/rfc822",
          ...(note ? { "X-CatPhish-Part": "words" } : {}) },
        body: raw,
        signal: stop.signal,
      });
      const reply = await response.json().catch(() => null);
      if (!response.ok) throw refused(response.status, reply && reply.detail);
      if (!reply || !TONES.includes(reply.tone) || !plain(reply.label) || !["reasons", "next", "checks"].every((part) => Array.isArray(reply[part]))) {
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

  /** Does this letter go with the one before it, as one letter on the screen? */
  function sticks(letters, at) {
    if (/[\p{M}\p{Emoji_Modifier}\u200D\u0E33\u0EB3]/u.test(letters[at]) || letters[at - 1] === "\u200D") return true;
    if (!letterCutter) return false;
    // Far enough back for any letter: there is nothing longer than a few signs, but for a pile of accents.
    const near = letters.slice(Math.max(0, at - 40), at).join("");
    return letterCutter.segment(near + letters.slice(at, at + 9).join("")).containing(near.length).index !== near.length;
  }

  /** The first `most` letters, never half of one: an emoji is two halves in JavaScript, and accents stay on. */
  function cut(text, most) {
    const letters = Array.from(text);
    let end = Math.min(most, letters.length);
    while (end > 0 && end < letters.length && sticks(letters, end)) end--;
    return letters.slice(0, end).join("");
  }

  /** One line of plain text. An address in it is written so it can't be tapped. */
  function plain(value, most = 600) {
    const text = (typeof value === "string" ? value : "").replace(/\p{Variation_Selector}/gu, "")
      .replace(new RegExp(`[${BLANK}\\p{Cc}\\p{Cf}\\p{Co}\\p{Cs}]+`, "gu"), " ").trim()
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

  /** An AI's words after our line: they go below the steps, as on the website. */
  function noted(ai) {
    return typeof ai === "string" && ai.startsWith(AI_NOTE);
  }

  /** The warning signs. Without any, what our AI saw, or, only when nothing was
   *  found, what the checks that ran have to say. */
  function reasonsIn({ warned, tone, ai, reasons, checks }) {
    const calm = !warned && tone === "ok";
    // A check that saw nothing is no reason for a warning, so it isn't shown as one.
    const found = warned || calm ? reasons : ai && !noted(ai) ? [{ title: "AI review", detail: ai }]
      : checks.filter((check) => check.status === "hit").map(({ name, detail }) => ({ title: name, detail }));
    return { heading: calm ? "What we noticed" : "Why",
      items: found.map((one) => [plain(one.title), plain(one.detail)]).filter(([title]) => title).slice(0, 3) };
  }

  function showAnswer({ subject, note }, reply) {
    const heading = show(plain(reply.label), reply.tone === "neutral" ? "" : reply.tone);
    // The website lists every check under its answer. This pane doesn't.
    add(out, "p", plain(reply.advice).replace(", and they're listed below", ""));
    if (note) add(out, "p", NOTES[note]);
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
    const steps = reply.next.map((step) => plain(step)).filter(Boolean);
    if (steps.length) {
      add(out, "h2", "What to do now");
      const list = steps.length > 1 ? add(out, "ol") : out;
      steps.forEach((step) => add(list, steps.length > 1 ? "li" : "p", step));
    }
    if (noted(reply.ai)) {
      add(out, "h2", "AI review");
      add(out, "p", plain(reply.ai, 601 + AI_NOTE.length));
    }
    add(out, "p", "A second opinion, not a guarantee.", "fine");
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
      showAnswer(email, await ask(email));
    } catch (error) {
      showProblem(error.kind, error.note);
    } finally {
      checking = false;
      button.disabled = false;
    }
  }

  button.addEventListener("click", check);
})();

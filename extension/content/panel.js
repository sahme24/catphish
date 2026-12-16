// Shared by the isolated inbox panel and the toolbar. Only display text and
// server-captured JPEGs. Never embed the destination or request its favicon.
globalThis.CatPhishPanel = (() => {
  const css = `
    .cp-evidence { margin: 10px 0; overflow-wrap: anywhere; color: #e4d9cb; font-size: 12px; }
    .cp-evidence summary { color: #ffc380; cursor: pointer; font-weight: 650; padding: 7px 0; }
    .cp-evidence details { border-top: 1px solid #514337; }
    .cp-evidence p { margin: 4px 0 8px; }
    .cp-evidence .cp-tag { margin: 10px 0 4px; font-weight: 700; color: #ffbd72; }
    .cp-evidence img { display:block; width:100%; height:auto; border-radius:6px; margin:5px 0; }
    .cp-evidence button { border: 1px solid #c88440; border-radius: 8px; width:100%;
      background:#33271c; color:#ffca89; cursor:pointer; padding:8px; font:inherit; font-weight:650; }
    .cp-evidence button:disabled { opacity:.7; cursor:progress; }
    .cp-evidence :focus-visible { outline:2px solid #ffb75c; outline-offset:1px; }
    .cp-progress { color:#ffca89; font: 600 13px/1.5 system-ui,sans-serif; padding:6px 0; overflow-wrap:anywhere; }
  `;
  function node(tag, text, className) {
    const n = document.createElement(tag);
    if (text) n.textContent = text;
    if (className) n.className = className;
    return n;
  }

  // Local context is displayed alongside the server score. Never turn one
  // ambiguous phrase or a tracking redirect into a verdict on its own.
  function localChecks(text, body) {
    const notes = [];
    const normalized = text.slice(0, 20000).normalize("NFKC").replace(/[\u200B-\u200D\uFEFF]/g, "");
    if (/\b(?:share|send|enter|confirm|reply with|provide|verify)\b.{0,45}\b(?:password|passcode|security code|one.time code|bank details|card number)\b/i.test(normalized)) {
      notes.push("The wording asks for account or payment details. Verify through a trusted channel.");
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
            notes.push("A visible web address points to another host. Mail services can also rewrite links.");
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
      notes.push("The inbox view lacks original mail headers. SPF, DKIM and DMARC could not be verified here.");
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
    if (data.cached) {
      box.append(node("p", "Saved result · Scan again for live evidence and screenshots."));
      return box;
    }
    if (data.hasAiSummary) box.append(title(data.deep ? "Claude · Deep investigation" : "Claude review"), node("p", data.summary));
    if (data.local?.length) {
      const details = node("details");
      details.open = data.local.length > 1 || !data.local[0].startsWith("The inbox");
      details.append(node("summary", "On this device"), ...data.local.map(note => node("p", note)));
      box.append(details);
    }
    if (data.checks?.length) box.append(node("p", "Checks reported · " + data.checks.join(" · ")));
    const visits = [...(data.visits || []), ...(data.captures || [])];
    if (visits.length) {
      box.append(title("Isolated browser"));
      for (const visit of visits) {
        const details = node("details");
        details.append(node("summary", `${visit.domain} · ${visit.status}${visit.jpeg ? " · Screenshot" : ""}`));
        if (visit.path && visit.path !== visit.domain) details.append(node("p", visit.path));
        if (visit.signal) details.append(node("p", visit.signal));
        if (visit.jpeg) {
          const img = node("img");
          img.alt = "Isolated browser capture for " + visit.domain;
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
      const status = node("p", "Uses one deep review. Claude may check more links in isolation.");
      status.setAttribute("role", "status");
      button.addEventListener("click", event => {
        if (!event.isTrusted || button.disabled) return;
        button.disabled = true;
        status.textContent = "Starting the investigation…";
        investigate(text => { status.textContent = text; }, error => {
          button.disabled = false;
          status.textContent = error + " Your original result is still shown.";
        });
      });
      box.append(button, status);
    }
    return box;
  }

  return Object.freeze({ css, localChecks, run, evidence });
})();

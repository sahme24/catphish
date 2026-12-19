// The whole email as Gmail stores it ("Show original"), for the server's
// SpamAssassin check, which needs the headers to work. Loaded before mail.js.
//
// Only used after the person agreed to consent version 4 and pressed scan.
// The request goes to mail.google.com itself, with the person's own Gmail
// session, the same page Gmail opens for "Show original". Attachment contents
// are emptied before anything leaves the browser: their names and types stay,
// the files don't. If any step fails, the scan falls back to the short form
// (sender, subject, start of the text and links).
globalThis.CatPhishOriginal = (() => {
  // The server refuses more than 1.5 MB; keep room for the request around it.
  const MAX_CHARS = 1_400_000;
  const MAX_DEPTH = 8;

  function splitHead(part) {
    const m = /\r?\n\r?\n/.exec(part);
    if (!m) return [part, "", ""];
    return [part.slice(0, m.index), m[0], part.slice(m.index + m[0].length)];
  }

  function header(head, name) {
    const unfolded = head.replace(/\r?\n[ \t]+/g, " ");
    const m = new RegExp(`^${name}[ \\t]*:[ \\t]*(.*)$`, "im").exec(unfolded);
    return m ? m[1].trim() : "";
  }

  function boundary(contentType) {
    const m = /boundary[ \t]*=[ \t]*(?:"([^"]+)"|([^\s;]+))/i.exec(contentType);
    return m ? m[1] || m[2] : "";
  }

  // Keeps headers and readable text; empties every attachment and any part
  // that isn't text (pictures, documents, archives).
  function stripAttachments(part, depth = 0) {
    const [head, gap, body] = splitHead(part);
    const contentType = header(head, "Content-Type") || "text/plain";
    const type = contentType.toLowerCase();
    const disposition = header(head, "Content-Disposition").toLowerCase();
    if (type.startsWith("multipart/")) {
      const mark = boundary(contentType);
      if (!mark || depth >= MAX_DEPTH) return head + gap;
      const delimiter = "--" + mark;
      const pieces = body.split(delimiter);
      return head + gap + pieces.map((piece, i) => {
        if (i === 0 || piece.startsWith("--")) return piece;
        const lead = /^[ \t]*\r?\n/.exec(piece);
        if (!lead) return piece;
        return lead[0] + stripAttachments(piece.slice(lead[0].length), depth + 1);
      }).join(delimiter);
    }
    if (disposition.startsWith("attachment") || !/^(text\/|message\/rfc822)/.test(type)) {
      return head + gap;
    }
    if (type.startsWith("message/rfc822")) return head + gap + stripAttachments(body, depth + 1);
    return part;
  }

  // Header names every delivered email has and a typed message doesn't.
  function looksDelivered(raw) {
    const [head] = splitHead(raw);
    return Boolean(header(head, "Received") && header(head, "Message-ID") && header(head, "Date"));
  }

  // Gmail's own key for the signed-in account (GLOBALS[9]). Gmail puts it in
  // an inline script; this reads the page's text, never its JavaScript.
  function accountKey(doc) {
    for (const script of doc.querySelectorAll("script:not([src])")) {
      const m = /GLOBALS\s*=\s*\[(?:[^,\]]*,){9}\s*"([0-9a-f]{6,16})"/.exec(script.textContent || "");
      if (m) return m[1];
    }
    const link = doc.querySelector('a[href*="ik="]');
    const m = link && /[?&]ik=([0-9a-f]{6,16})\b/.exec(link.getAttribute("href") || "");
    return m ? m[1] : "";
  }

  function originalUrl(rawId, loc, doc) {
    const id = String(rawId || "").replace(/^#/, "");
    if (!/^msg-[af]:\d{5,25}$/.test(id)) return "";
    const account = /^\/mail\/u\/(\d{1,2})\//.exec(loc.pathname);
    const params = new URLSearchParams({ view: "om", permmsgid: id });
    const ik = accountKey(doc);
    if (ik) params.set("ik", ik);
    return `${loc.origin}/mail/u/${account ? account[1] : "0"}/?${params}`;
  }

  // The "Show original" page holds the email in a <pre>; a download is plain text.
  function readPage(text, type) {
    if (!/html/i.test(type)) return text;
    const page = new DOMParser().parseFromString(text, "text/html");
    return page.querySelector("#raw_message_text, pre.raw_message_text")?.textContent || "";
  }

  async function fetchGmail(rawId, signal) {
    const url = originalUrl(rawId, location, document);
    if (!url) return "";
    try {
      const res = await fetch(url, { credentials: "include", redirect: "error", signal });
      if (!res.ok) return "";
      const raw = readPage(await res.text(), res.headers.get("content-type") || "");
      if (!raw || !looksDelivered(raw)) return "";
      const stripped = stripAttachments(raw.replace(/\r?\n/g, "\r\n"));
      return stripped.length <= MAX_CHARS ? stripped : "";
    } catch {
      return "";
    }
  }

  return Object.freeze({ fetchGmail, stripAttachments, looksDelivered, originalUrl, MAX_CHARS });
})();

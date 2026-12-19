// The whole email as Gmail stores it ("Show original"), for the server's
// SpamAssassin check, which needs the headers to work. Loaded before mail.js.
//
// Only used after the person agreed to consent version 4 and pressed scan.
// The request goes to mail.google.com itself, with the person's own Gmail
// session, the same page Gmail opens for "Show original". Before anything
// leaves the browser:
// - every header is kept except Bcc and its kin (Resent-Bcc, X-Bcc);
// - only text/plain and text/html bodies in a known ASCII-based character set
//   are kept, without embedded data: URIs, uuencoded or yEnc blocks or long
//   runs of base64;
// - every other body is emptied: attachments (any part with a file name, or
//   marked as one), pictures, calendar and contact files, spreadsheets;
// - anything this can't read for certain (an odd boundary, a coded embedded
//   email, a broken header) is dropped, not sent.
// An original over 2 MB isn't read at all: the scan sends the short form, so
// a huge email can't hold up the Gmail tab.
// Attachment names and types stay. If any step fails, the scan falls back to
// the short form (sender, subject, start of the text and links).
globalThis.CatPhishOriginal = (() => {
  // The server refuses more than 1.5 MB; keep room for the request around it.
  const MAX_CHARS = 1_400_000;
  // Larger originals are not parsed here (this runs on Gmail's own page).
  const MAX_SOURCE = 2_000_000;
  const MAX_DEPTH = 8;
  const KEPT_TYPES = new Set(["text/plain", "text/html"]);
  const PLAIN_CODING = new Set(["", "7bit", "8bit", "binary"]);
  const HIDDEN = /(?:^|-)bcc$/i;
  // Character sets where ASCII letters are ASCII bytes, so the patterns below
  // see what a mail program shows. Any other body is dropped.
  const CHARSETS = new RegExp("^(?:us-ascii|ascii|utf-?8|iso-8859-[0-9]{1,2}|latin-?1|(?:windows|cp)-?125[0-8]"
    + "|koi8-[ru]|gb2312|gbk|gb18030|big5|euc-(?:kr|jp)|shift_jis|iso-2022-jp|ks_c_5601-1987|tis-620)$", "i");
  const FIELD = /^[!-9;-~]+[ \t]*:/;
  const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+/;
  // RFC 2046: up to 70 of these, not ending in a space.
  const BOUNDARY = /^[0-9A-Za-z'()+_,\-./:=? ]{0,69}[0-9A-Za-z'()+_,\-./:=?]$/;

  // Header, the blank line, body. Text is CRLF by now.
  function splitHead(part) {
    if (part.startsWith("\r\n")) return ["", "\r\n", part.slice(2)];
    const at = part.indexOf("\r\n\r\n");
    if (at < 0) return [part, "", ""];
    return [part.slice(0, at), "\r\n\r\n", part.slice(at + 4)];
  }

  // Header fields, each with its folded lines. null if a line isn't a header.
  function fields(head) {
    if (!head) return [];
    const list = head.split(/\r\n(?![ \t])/);
    return list.every((f) => FIELD.test(f)) ? list : null;
  }

  function nameOf(field) {
    return field.slice(0, field.indexOf(":")).trim().toLowerCase();
  }

  // The one value of a header: "" if missing, null if there are two.
  function only(list, name) {
    const found = list.filter((f) => nameOf(f) === name);
    if (found.length > 1) return null;
    return found.length ? found[0].slice(found[0].indexOf(":") + 1).replace(/\r\n[ \t]+/g, " ").trim() : "";
  }

  // "main; a=b; c="d"" as {main, params}. null when it can't be read for
  // certain: comments, a parameter twice, a quote left open, stray text.
  function parseField(value, main) {
    const head = main.exec(value);
    if (!head) return null;
    let rest = value.slice(head[0].length);
    const params = {};
    for (;;) {
      rest = rest.replace(/^[ \t]+/, "");
      if (!rest) break;
      if (rest[0] !== ";") return null;
      rest = rest.slice(1).replace(/^[ \t]+/, "");
      if (!rest) break;
      const name = TOKEN.exec(rest);
      if (!name) return null;
      rest = rest.slice(name[0].length).replace(/^[ \t]+/, "");
      if (rest[0] !== "=") return null;
      rest = rest.slice(1).replace(/^[ \t]+/, "");
      let val;
      if (rest[0] === '"') {
        val = "";
        let i = 1;
        for (; i < rest.length && rest[i] !== '"'; i++) {
          if (rest[i] === "\\") i++;
          val += rest[i] ?? "";
        }
        if (i >= rest.length) return null;
        rest = rest.slice(i + 1);
      } else {
        const tok = TOKEN.exec(rest);
        if (!tok) return null;
        val = tok[0];
        rest = rest.slice(tok[0].length);
      }
      const key = name[0].toLowerCase();
      if (key in params) return null;
      params[key] = val;
    }
    return { main: head[0].toLowerCase(), params };
  }

  const MEDIA = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+\/[!#$%&'*+.^_`|~0-9A-Za-z-]+/;
  const named = (params) => Object.keys(params).some((k) => /^(?:file)?name(?:\*|$)/.test(k));

  // ---- quoted-printable and base64, kept as they came -------------------

  // "=XX" and its byte, both ways, worked out once.
  const BYTE = {};
  const ESCAPE = [];
  for (let b = 0; b < 256; b++) {
    const code = b.toString(16).toUpperCase().padStart(2, "0");
    ESCAPE.push("=" + code);
    BYTE[code] = BYTE[code.toLowerCase()] = String.fromCharCode(b);
  }

  function fromQP(text) {
    return text.replace(/=\r\n/g, "").replace(/=([0-9A-Fa-f]{2})/g, (_, h) => BYTE[h] ?? BYTE[h.toUpperCase()]);
  }

  const hex = (b) => ESCAPE[b];
  // A byte stays a byte; a character past one byte is written as UTF-8.
  const hexBytes = (c) => c.charCodeAt(0) < 256 ? hex(c.charCodeAt(0)) : [...new TextEncoder().encode(c)].map(hex).join("");

  function toQP(bin) {
    return bin.split("\r\n").map((line) => {
      const enc = line.replace(/[^\t -<>-~]/gu, hexBytes).replace(/[\t ]$/, hexBytes);
      const out = [];
      let at = 0;
      while (enc.length - at > 76) {
        // Never cut an =XX in two.
        let cut = at + 75;
        const eq = enc.lastIndexOf("=", cut - 1);
        if (eq > cut - 3) cut = eq;
        out.push(enc.slice(at, cut) + "=");
        at = cut;
      }
      out.push(enc.slice(at));
      return out.join("\r\n");
    }).join("\r\n");
  }

  function fromBase64(text) {
    const clean = text.replace(/[\r\n\t ]/g, "");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) return null;
    try {
      return atob(clean);
    } catch {
      return null;
    }
  }

  function toBase64(bin) {
    return (btoa(bin).match(/.{1,76}/g) || []).join("\r\n") + "\r\n";
  }

  // ---- what a kept text may not carry -------------------------------------

  const COLON = "(?::|&colon;|&#0*58;?|&#x0*3a;?)";
  // Outside tags a data: URI ends at the next space or quote, so visible
  // words after it stay.
  const PLAIN_DATA = new RegExp(`data${COLON}[^\\s"'<>]+`, "gi");
  const UUENCODE = /^(begin(?:-base64)? [0-7]{3,4} [^\r\n]*)\r?\n[\s\S]*?(?:^(?:end|====)[ \t]*(?=\r?\n|$)|$(?![\s\S]))/gm;
  const YENC = /^(=ybegin [^\r\n]*)\r?\n[\s\S]*?(?:^=yend[^\r\n]*|$(?![\s\S]))/gm;

  // What a browser reads in a tag: character references and CSS escapes
  // decoded, tabs and line breaks gone (URLs ignore them).
  function asRead(tag) {
    return tag.replace(/&#x([0-9a-f]{1,8});?|&#([0-9]{1,10});?|&(colon|tab|newline);|\\([0-9a-f]{1,6})[ \t]?/gi,
      (m, hx, dec, name, css) => {
        if (name) return name.toLowerCase() === "colon" ? ":" : "";
        const code = parseInt(hx || css || dec, hx || css ? 16 : 10);
        return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
      }).replace(/[\t\r\n]/g, "");
  }

  // A tag that carries a data: URI, however it is written, loses its
  // attributes. One scan: a piece runs from "<" to the next "<" or ">".
  function scrubTags(html) {
    return html.replace(/<[^<>]*>?/g, (tag) => {
      if (!/data:/i.test(asRead(tag))) return tag;
      const name = /^<\/?[A-Za-z][\w:-]*/.exec(tag);
      return name ? name[0] + (tag.endsWith(">") ? ">" : "") : "";
    });
  }

  // A file written out as base64 text: a word of 200 or more base64
  // characters, or neighbouring base64 words of 8 or more that add up to
  // 160. One pass over the words. A link is never one (it has ":" and ".").
  const WORD = /\S+/g;
  const BASE64_WORD = /^[A-Za-z0-9+/]+={0,2}$/;
  function removeBlobs(text) {
    const cuts = [];
    let start = -1;
    let end = -1;
    let total = 0;
    let count = 0;
    const close = () => {
      if (total >= 200 || (count > 1 && total >= 160)) cuts.push([start, end]);
      start = -1;
      total = 0;
      count = 0;
    };
    WORD.lastIndex = 0;
    for (let m = WORD.exec(text); m; m = WORD.exec(text)) {
      const word = m[0];
      if (word.length >= 8 && BASE64_WORD.test(word)) {
        if (start < 0) start = m.index;
        end = m.index + word.length;
        total += word.length;
        count++;
      } else if (start >= 0) {
        close();
      }
    }
    if (start >= 0) close();
    if (!cuts.length) return text;
    const out = [];
    let at = 0;
    for (const [from, to] of cuts) {
      out.push(text.slice(at, from));
      at = to;
    }
    out.push(text.slice(at));
    return out.join("");
  }

  function scrub(text, type) {
    const tagged = type === "text/html" ? scrubTags(text) : text;
    return removeBlobs(tagged
      .replace(PLAIN_DATA, "data:,")
      .replace(UUENCODE, "$1\r\nend")
      .replace(YENC, "$1\r\n=yend"));
  }

  function cleanText(body, type, coding) {
    if (PLAIN_CODING.has(coding)) return scrub(body, type);
    if (coding === "quoted-printable") return toQP(scrub(fromQP(body), type));
    if (coding === "base64") {
      const bin = fromBase64(body);
      return bin === null ? null : toBase64(scrub(bin, type));
    }
    return null;
  }

  // ---- the parts ------------------------------------------------------------

  function stripMultipart(body, mark, depth, marks, inner) {
    const delimiter = "--" + mark;
    const lines = body.split("\r\n");
    const parts = [];
    let current = null;
    let closed = false;
    for (const line of lines) {
      const bare = line.replace(/^[ \t]+/, "");
      if (bare.startsWith(delimiter)) {
        const tail = bare.slice(delimiter.length);
        // Indented, or with more after it: some mail program may still take
        // it for a boundary, so nothing in this multipart is sent.
        if (bare !== line) return null;
        if (/^--[ \t]*$/.test(tail)) {
          if (current) parts.push(current);
          closed = true;
          break;
        }
        if (!/^[ \t]*$/.test(tail)) return null;
        if (current) parts.push(current);
        current = [];
        continue;
      }
      if (current) current.push(line);   // before the first delimiter: dropped
    }
    if (!closed && current) parts.push(current);
    const out = [];
    for (const part of parts) out.push(delimiter, stripPart(part.join("\r\n"), depth + 1, marks, inner));
    out.push(delimiter + "--", "");     // after the last one: dropped
    return out.join("\r\n");
  }

  function stripPart(part, depth, marks, fallback) {
    const [head, gap, body] = splitHead(part);
    const list = fields(head);
    if (!list) return "";
    const kept = list.filter((f) => !HIDDEN.test(nameOf(f))).join("\r\n");
    const bare = kept + gap;
    if (depth > MAX_DEPTH || !body) return bare;
    const typeValue = only(list, "content-type");
    const dispValue = only(list, "content-disposition");
    const coding = only(list, "content-transfer-encoding");
    if (typeValue === null || dispValue === null || coding === null) return bare;
    const type = typeValue ? parseField(typeValue, MEDIA) : { main: fallback, params: {} };
    const disp = dispValue ? parseField(dispValue, TOKEN) : { main: "", params: {} };
    // A name or a second boundary hidden in another parameter's quotes: a
    // mail program could read it either way, so the part goes.
    if (!type || !disp || (typeValue.match(/boundary\s*\*?[0-9]*\*?\s*=/gi) || []).length > 1
        || /(?:file)?name\s*\*?[0-9]*\*?\s*=/i.test(typeValue + ";" + dispValue) && !named({ ...type.params, ...disp.params })) {
      return bare;
    }
    const lowCoding = coding.toLowerCase();
    // Base64 with no type says nothing about what it is.
    if (!typeValue && lowCoding === "base64") return bare;
    if (type.main.startsWith("multipart/")) {
      const mark = type.params.boundary;
      if (!PLAIN_CODING.has(lowCoding) || !mark || !BOUNDARY.test(mark)
          || Object.keys(type.params).some((k) => k.startsWith("boundary*"))
          || marks.some((m) => m.startsWith(mark) || mark.startsWith(m))) {
        return bare;
      }
      const inner = type.main === "multipart/digest" ? "message/rfc822" : "text/plain";
      const parts = stripMultipart(body, mark, depth, marks.concat(mark), inner);
      return parts === null ? bare : kept + gap + parts;
    }
    if (disp.main === "attachment" || named(type.params) || named(disp.params)) return bare;
    if (type.main === "message/rfc822") {
      if (!PLAIN_CODING.has(lowCoding)) return bare;
      return kept + gap + stripPart(body, depth + 1, marks, "text/plain");
    }
    const charset = type.params.charset;
    if (!KEPT_TYPES.has(type.main) || (charset !== undefined && !CHARSETS.test(charset))) return bare;
    const text = cleanText(body, type.main, lowCoding);
    return text === null ? bare : kept + gap + text;
  }

  // A lone CR or LF ends a line for some mail programs, so for us too.
  const crlf = (text) => text.replace(/\r\n|\r|\n/g, "\r\n");

  function stripAttachments(raw) {
    return stripPart(crlf(raw), 0, [], "text/plain");
  }

  // Header names every delivered email has and a typed message doesn't.
  function looksDelivered(raw) {
    const list = fields(splitHead(crlf(raw))[0]);
    return Boolean(list && ["received", "message-id", "date"].every((n) => list.some((f) => nameOf(f) === n)));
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
      const page = await res.text();
      // The page escapes "<" and "&", so it is a little larger than the email.
      if (page.length > MAX_SOURCE * 1.25) return "";
      const raw = readPage(page, res.headers.get("content-type") || "");
      if (!raw || raw.length > MAX_SOURCE || !looksDelivered(raw)) return "";
      const stripped = stripAttachments(raw);
      return stripped.length <= MAX_CHARS ? stripped : "";
    } catch {
      return "";
    }
  }

  return Object.freeze({ fetchGmail, stripAttachments, looksDelivered, originalUrl, MAX_CHARS, MAX_SOURCE });
})();

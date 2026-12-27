// The pane behind "Check this email" in Outlook.
//
// - Nothing of the email is read before the tap, and nothing is sent.
// - One tap reads the open email once and sends it once, to /api/scan. The
//   server gets what the browser extension sends it from Outlook: the sender,
//   Reply-To, the subject, at most 2,000 characters of its words and 25 links.
//   Clearly hidden ones stay here. The ones we can't be sure about come last.
// - It only reads. It never opens, writes or changes an email.
// - Nothing is kept on the device. The answer goes on the page as plain text.
(() => {
  "use strict";

  const MAX_TEXT = 2000;
  const MAX_LINKS = 25;
  const MAX_HEADER = 512;
  const OUTLOOK_MS = 15000;     // how long Outlook gets to answer
  const HEADERS_MS = 5000;
  const SCAN_MS = 150000;       // longer than our server's own waiting line and time limits
  // What counts as seen, in the email as it is laid out here.
  const WIDEST = 5000;          // px. Nobody scrolls further to the side than this
  const WIDE = 800;             // px. What shows of a wide email before anybody scrolls
  const SMALLEST = 5;           // px. Smaller letters can't be read
  const SMALL = 8;              // px. Smaller letters are hard to read
  const FAINT = 0.1;            // how solid something is, from 0 to 1
  const ALIKE = 24;             // of 255. Two colours this close look like one
  const CLEAR = 48;             // of 255. Two colours further apart than this don't
  const FINGER = 24;            // px. A finger lands on a link this big, whatever it looks like
  const [SHOWN, SCROLLED, LIKELY, DOUBTFUL] = [3, 2, 1, 0];     // how sure it is that a person sees something
  const ROW = 64;               // px. The page is searched in rows this high
  const SCREEN = 600;           // px. The height of the frame the email is laid out in
  const PICTURES_MS = 1500;
  const MOST_COMPARED = 2e7;    // about a second's work
  const MOST_ASKED = 5e4;       // points of the page, the same
  // Stands in for every picture, so its place and size stay and nothing is loaded.
  const PICTURE = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='40'/%3E";
  // Characters that show nothing. Not all of them count as spaces in JavaScript.
  const BLANK = "\\s\\p{Default_Ignorable_Code_Point}\\u2800";
  const SHOWS = new RegExp(`[^${BLANK}]`, "u");
  // These and accents go on or next to another letter and take no room of their own.
  const NO_ROOM = new RegExp(`[${BLANK}\\p{M}]+`, "gu");
  // At the start of a text they belong to the letter before it, like the later parts of a Korean letter.
  const MARKS = /^\p{Default_Ignorable_Code_Point}*(?:[\u1160-\u11FF\uD7B0-\uD7FB]{1,3}|\p{M})[\p{M}\p{Default_Ignorable_Code_Point}]*/u;
  const IN_WORD = /[^\s\u2588\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}\p{Script=Myanmar}\u3000-\u303F\uFF00-\uFFEF]/u;
  // An address can hold any letter, but for spaces, quotes and the full stops and brackets of Chinese and Japanese.
  const IN_ADDRESS = /[^\s\u2588<>"\u201C\u201D\u3000-\u3003\u3008-\u3011\uFF08\uFF09\uFF0C\uFF1B]/u;
  // These know what is one letter on the screen, and one word, in any language. An older browser doesn't have them.
  const [letterCutter, wordCutter] = ["grapheme", "word"].map((granularity) => (typeof Intl.Segmenter === "function" ? new Intl.Segmenter(undefined, { granularity }) : null));
  const LONGEST = 30;           // letters. Where words are written without spaces, a longer row isn't one word or name
  const PILE = /\p{M}[\p{M}\p{Default_Ignorable_Code_Point}]{4,}/gu;
  // What the browser says of a gradient, next to its colours. Anything else in there may be a picture.
  const GRADIENT = new RegExp("[a-z-]*gradient\\(|\\b(to|at|from|in|top|left|right|bottom|center|circle|ellipse|(closest|farthest)-(side|corner)|calc|none"
    + "|s?rgb(-linear)?|e(?=-?\\d))\\b|[\\d.]+(px|deg|turn|g?rad|%)?|[\\s(),+-]", "g");
  // What the email's frame may load: nothing at all, but for the stand-in pictures written in this file.
  const NO_LOADS = "default-src 'none'; img-src data:; style-src 'unsafe-inline'";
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
    return address && name && name !== address ? named(name, address, MAX_HEADER) : address || cut(name, MAX_HEADER);
  }

  /** `Name <address>` in `room` letters. The name gives way, the address never does. */
  function named(name, address, room) {
    const short = cut(name, Math.max(0, room - Array.from(address).length - 3)).trim();
    return short ? `${short} <${address}>` : `<${address}>`;
  }

  /** A header without its comments in brackets, (like (this) one). Brackets in a
   *  name in quotes are no comment. One that never ends takes the rest with it,
   *  unless there is no address before it. */
  function withoutComments(value) {
    const ends = new Map(), open = [];
    for (const { 0: sign, index } of value.matchAll(/\\[^]|[()]/g)) {
      if (sign === "(") open.push(index);
      else if (sign === ")" && open.length) ends.set(open.pop(), index + 1);
    }
    const next = /"(?:\\[^]|[^"\\])*"|\\?[^]/y;       // a name in quotes, or one letter
    let kept = "", at = 0;
    while (at < value.length) {
      if (value[at] === "(" && !ends.has(at) && kept.includes("@")) break;
      next.lastIndex = at;
      const end = value[at] === "(" && ends.get(at);
      kept += end ? " " : next.exec(value)[0];
      at = end || next.lastIndex;
    }
    return kept;
  }

  /** A Reply-To that is too long, with its names cut and every address kept. */
  function shorter(value) {
    if (Array.from(value).length <= MAX_HEADER) return value;
    // A name in quotes can hold a comma or a made-up address, so it is put aside first.
    const aside = [];
    const entries = withoutComments(value).replace(/"(?:\\.|[^"\\])*"/g, (name) => `\0${aside.push(name) - 1}\0`)
      .replace(/<[^<>@]*@[^<>]*>/g, "$&,").split(/[,;]/).map((entry) => {
      // Whatever else stands around it, what looks like an address is one.
      const [, before, inBrackets] = /^([^]*)<([^<>@]*@[^<>]*)>/.exec(entry) || [];
      const address = inBrackets ?? (/[^\s<>()\0]+@[^\s<>()\0]+/.exec(entry) || [""])[0];
      const name = (before || "").replace(/\0(\d+)\0/g, (_, at) => aside[at]);
      return [name.replace(/[<>",;()\\\0]/g, " ").replace(/\s+/g, " ").trim(), address.replace(/\0\d*/g, "").trim()];
    }).filter(([, address]) => address);
    if (!entries.length) return cut(value, MAX_HEADER);
    const room = Math.floor(MAX_HEADER / entries.length) - 2;
    return entries.map(([name, address]) => {
      const short = cut(name, Math.max(0, room - Array.from(address).length - 5)).trim();
      return short ? `"${short}" <${address}>` : `<${address}>`;
    }).join(", ");
  }

  /** Only newer Outlooks on a computer can say. The other headers stay here. */
  async function readReplyTo(item) {
    if (!Office.context.requirements.isSetSupported("Mailbox", "1.8")) return "";
    const headers = await given((done) => item.getAllInternetHeadersAsync(done), HEADERS_MS);
    const found = /^Reply-To:(.*)$/im.exec((headers || "").replace(/\r\n?/g, "\n").replace(/\n[ \t]+/g, " "));
    return found ? shorter(found[1].trim()) : "";
  }

  async function readBody(item) {
    const html = await given((done) => item.body.getAsync(Office.CoercionType.Html, done), OUTLOOK_MS);
    if (html !== null) return look(html);
    const text = await given((done) => item.body.getAsync(Office.CoercionType.Text, done), OUTLOOK_MS);
    if (text === null) throw new Problem("unread");
    // This way Outlook leaves out where the links go.
    const kept = wholeWords(Array.from(squeeze(text)), MAX_TEXT).join("");
    return { text: kept, links: [], linksUnread: true, wordsUnread: SHOWS.test(text) && !SHOWS.test(kept) };
  }

  /** The browser's own ways into the email. An element can carry the name "body"
   *  or "remove", and `page.body` or `form.remove` is then that element. So
   *  nothing of the email is ever asked by such a name, only through these. */
  function ownWays() {
    const own = (type, name) => {
      const made = Object.getOwnPropertyDescriptor(type.prototype, name);
      const way = Function.prototype.call.bind(made.get || made.value);
      return (node, ...given) => way(node, ...given);
    };
    return {
      all: own(Document, "querySelectorAll"), root: own(Document, "documentElement"), adopt: own(Document, "adoptNode"),
      walker: own(Document, "createTreeWalker"), range: own(Document, "createRange"), make: own(Document, "createElement"),
      parent: own(Node, "parentElement"), swap: own(Node, "replaceChild"),
      name: own(Element, "localName"), read: own(Element, "getAttribute"), write: own(Element, "setAttribute"),
      clear: own(Element, "removeAttribute"), remove: own(Element, "remove"), box: own(Element, "getBoundingClientRect"),
      boxes: own(Element, "getClientRects"), space: own(Element, "namespaceURI"), style: own(HTMLElement, "style"),
      sheets: own(Document, "styleSheets"), outerWidth: own(HTMLElement, "offsetWidth"), outerHeight: own(HTMLElement, "offsetHeight"),
      borderLeft: own(Element, "clientLeft"), borderTop: own(Element, "clientTop"),
      width: own(Element, "clientWidth"), height: own(Element, "clientHeight"),
      scroll: own(Element, "scrollTo"), scrolledX: own(Element, "scrollLeft"), scrolledY: own(Element, "scrollTop"),
      atPoint: own(Document, "elementFromPoint"), first: own(Element, "prepend"),
      loaded: own(HTMLImageElement, "decode"), pictureWidth: own(HTMLImageElement, "naturalWidth"),
    };
  }

  /** The words and links a person sees. The email is laid out in a frame nobody
   *  sees, because its own styles say what is hidden. Its scripts are off there,
   *  and nothing it points to is loaded, not from this site either: before the email
   *  goes in, the frame gets a Content-Security-Policy that forbids every load. */
  async function look(html) {
    const own = ownWays();
    const email = new DOMParser().parseFromString(html, "text/html");
    const all = (what) => [...own.all(email, what)];
    all("script, noscript, template, link, meta, base, iframe, frame, object, embed, source").forEach((node) => own.remove(node));
    all("[src], [srcset], [poster], [background], [loading], [crossorigin]").forEach((node) => {
      const picture = own.name(node) === "img" && (own.read(node, "src") ?? own.read(node, "srcset")) !== null;
      const behind = own.read(node, "background") !== null;
      ["src", "srcset", "poster", "background", "loading", "crossorigin"].forEach((name) => own.clear(node, name));
      if (picture) own.write(node, "src", PICTURE);
      if (behind) own.write(node, "background", PICTURE);
    });
    const targets = new Map(all("a, area").map((link) => [link, webAddress(own.read(link, "href") ?? own.read(link, "xlink:href"))])
      .filter(([, target]) => target));
    // A drawing may use a part of itself again, by its "#name". That loads nothing.
    all("*").filter((node) => own.name(node) !== "use" || !/^#/.test(own.read(node, "href") ?? own.read(node, "xlink:href") ?? ""))
      .forEach((node) => ["href", "xlink:href"].forEach((name) => own.clear(node, name)));
    const pictures = all("img[src]");
    // Whether the email holds any words at all, shown or not.
    const worded = all("body").some((body) => {
      const texts = own.walker(email, body, NodeFilter.SHOW_TEXT);
      for (let node = texts.nextNode(); node; node = texts.nextNode()) {
        if (!["style", "title"].includes(own.name(own.parent(node))) && SHOWS.test(node.data)) return true;
      }
      return false;
    });

    const frame = document.createElement("iframe");
    frame.setAttribute("sandbox", "allow-same-origin");
    frame.setAttribute("aria-hidden", "true");
    frame.tabIndex = -1;
    // As wide as an email is on this device, so the right parts of it show.
    const width = Math.min(window.screen.width, 800);
    frame.width = String(width);
    frame.height = String(SCREEN);
    frame.style.cssText = "position:fixed;left:-9999px;top:0;border:0;";
    document.body.append(frame);
    try {
      const inside = frame.contentDocument;
      const rule = inside.createElement("meta");
      rule.httpEquiv = "Content-Security-Policy";
      rule.content = NO_LOADS;
      inside.head.append(rule);
      own.swap(inside, own.adopt(inside, own.root(email)), own.root(inside));
      const helper = helperIn(own, inside);
      // The stand-in pictures come from this file, but a browser still takes a moment.
      await Promise.race([Promise.allSettled(pictures.map((picture) => own.loaded(picture))),
        new Promise((resolve) => setTimeout(resolve, PICTURES_MS))]);
      const seen = seenIn(own, frame.contentWindow, targets, width, helper);
      // It has words, yet none of them shows here. Outlook may show them all the same.
      return worded && !SHOWS.test(seen.text) ? { ...seen, wordsUnread: true } : seen;
    } finally {
      frame.remove();
    }
  }

  /** Our own style sheet in the email's frame. Its marks have names no email can know,
   *  and it comes first, so its rules win from the email's. After `on`, every element
   *  can be found by a point on it, but for the ones marked `skip`, and one marked
   *  `whole` isn't cut to a shape. */
  function helperIn(own, inside) {
    const [skip, whole, drawn, sized] = ["skip", "whole", "drawn", "sized"].map((name) => `${name}-${Math.random().toString(36).slice(2)}`);
    const sheet = own.make(inside, "style");
    own.first(own.all(inside, "head")[0], sheet);
    const add = (rules) => sheet.sheet.insertRule(`@layer ${skip}{${rules}}`, sheet.sheet.cssRules.length);
    // A browser leaves out what `content-visibility: auto` holds until it comes into view, and in this frame it never does.
    add(`[${drawn}]{content-visibility:visible!important;contain:content!important}[${sized}]{contain:strict!important}`);
    own.all(inside, "*").forEach((node) => {
      const looks = getComputedStyle(node);
      if (looks.contentVisibility !== "auto") return;
      if (/size|strict/.test(looks.contain)) own.write(node, sized, "");
      own.write(node, drawn, "");
      if (looks.contentVisibility === "auto") own.style(node).setProperty("content-visibility", "visible", "important");
    });
    let isOn = false;
    return { skip, whole, drawn, on: () => {
      if (!isOn) add(`*{pointer-events:auto!important;interactivity:auto!important}[${skip}]{pointer-events:none!important}[${whole}]{clip-path:none!important}`);
      isOn = true;
    } };
  }

  /** What shows of the laid out email, line by line and link by link. Each gets a
   *  rank: SHOWN when it clearly shows, null when it is clearly hidden (then it is
   *  left out), and LIKELY or DOUBTFUL when we can't be sure: words on a picture we
   *  don't load, under something else, behind a filter. LIKELY words stand out from
   *  every colour we know of behind them, DOUBTFUL ones don't. SCROLLED counts as
   *  shown too, but takes a scroll to see. */
  function seenIn(own, view, targets, width, helper) {
    const inside = view.document;
    const root = own.root(inside);
    own.box(root);              // Safari only knows where words are once something had it lay the email out
    const rtl = [root, ...own.all(inside, "body")].some((node) => getComputedStyle(node).direction === "rtl");
    const side = (wide) => ({ left: rtl ? width - wide : 0, top: 0, right: rtl ? width : wide, bottom: Infinity });
    // An area is always two boxes: what somebody can scroll to, and what shows before they do.
    // `lane` is the innermost box that scrolls, with the window it shows its content in.
    const page = { reach: side(WIDEST), rest: side(Math.max(width, WIDE)), lane: null };
    // On a dark page of its own (color-scheme), white words may show with nothing behind them.
    const darkPage = /dark/.test(getComputedStyle(root).colorScheme || "");
    own.style(root).setProperty("color-scheme", "light", "important");
    // Only a style sheet can draw before and after an element, or give its first line other looks.
    const rules = [...own.sheets(inside)].flatMap((sheet) => [...sheet.cssRules]).map((rule) => rule.cssText).join("\n");
    const parts = (names) => names.filter((name) => new RegExp(`:${name}`, "i").test(rules)).map((name) => `::${name}`);
    const drawnParts = parts(["before", "after"]), firstParts = parts(["first-line", "first-letter"]);

    const places = new Map();
    const texts = [];
    const pseudos = [];
    const lengths = new Map();
    let compared = 0, asked = 0;
    let painted = null;         // everything that paints, by where it is, once somebody asks

    // First where everything is, then what shows: what lies behind words can come after them.
    const start = { alpha: 1, scale: 1, ratio: [1, 1], flow: page, absolute: page, fixed: page, thick: [], inked: [], stuck: [], layers: null, block: null,
      holder: { box: { left: 0, top: 0 }, looks: {} } };
    const walker = own.walker(inside, root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    // What stands between two texts, as an index in GAPS, counted for every part of
    // the page that floats: a scrap that floats in a word doesn't break the word.
    const GAPS = ["", " ", "\t", "\n", "\n\n"];
    const gaps = new Map();
    const widen = (at, gap) => gaps.set(at.afloat, Math.max(gaps.get(at.afloat) || 0, gap));
    const taken = (at) => { const gap = gaps.get(at.afloat) || 0; gaps.delete(at.afloat); return gap; };
    for (let node = root; node; node = walker.nextNode()) {
      if (node.nodeType === Node.TEXT_NODE) {
        const at = places.get(own.parent(node));
        if (at.gone) continue;
        if (/\S/.test(node.data)) texts.push({ node, at, gap: taken(at) });
        else if (readable(at)) widen(at, 1);
      } else {
        const at = place(node, places.get(own.parent(node)) || start);
        // Numbered as they come, so an element holds everything from its number to its `last`.
        at.number = at.last = places.size;
        places.set(node, at);
        if (at.gone) continue;
        if (at.name === "br") widen(at, 3);
        else if (at.block === node && at.afloat !== node) widen(at, at.looks.display === "table-cell" ? 2 : 3);
      }
    }
    [...places.values()].reverse().forEach((at) => { if (at.above) at.above.last = Math.max(at.above.last, at.last); });

    const range = own.range(inside);
    texts.forEach((text) => { text.boxes = boxesOf(text.node, 0, text.node.data.length); });
    places.forEach((at) => {
      if (at.gone || !at.shaped || !cutAway(at)) return;
      places.forEach((other) => { if (other.number >= at.number && other.number <= at.last) other.gone = true; });
    });
    const found = new Map();    // the links that show
    const note = (link, top, rank) => {
      const known = found.get(link) || { top, rank };
      found.set(link, { top: Math.max(0, Math.min(top, known.top)), rank: Math.max(rank, known.rank) });
    };
    const pieces = [];
    let before = null;          // the last text with a letter in it
    gaps.clear();
    texts.forEach((text) => {
      const { at, node: { data } } = text;
      if (at.gone) return;
      widen(at, text.gap);      // also around words that turn out to be hidden
      // An accent can stand in a box of its own, often one without a width. It goes with the letter it sits on.
      const beside = before && before.at.afloat === at.afloat && before.at.block === at.block && !gaps.get(at.afloat) && /\S$/.test(before.node.data);
      const [marks] = (beside && MARKS.exec(data)) || [""];
      if (marks && before.kept && readable(at)) pieces[pieces.length - 1].words += marks;
      if (marks && !SHOWS.test(data.slice(marks.length))) {
        if (/\s/.test(data.slice(marks.length))) widen(at, 1);
        return;
      }
      if (SHOWS.test(data)) before = text;
      wordsIn(text, marks.length).forEach((piece, nth) => {
        const last = pieces.length ? pieces[pieces.length - 1].at : at;
        const apart = last === at || last.block === at.block ? 0 : last.paragraph || at.paragraph ? 4 : 3;
        const between = nth ? 0 : taken(at);
        pieces.push({ ...piece, at, index: pieces.length, gap: between === 2 && apart === 3 ? 2 : Math.max(between, apart) });
        if (at.link) note(at.link, piece.top, at.taps === "none" ? Math.min(piece.rank, LIKELY) : piece.rank);
      });
    });
    const mapped = new Map();   // pictures with several links on them
    places.forEach((at, node) => {
      if (at.gone || at.looks.display === "contents" || at.looks.visibility !== "visible") return;
      const box = overlap(own.box(node), at.around.reach);
      const picture = pictureRank(node, at, box);
      // A finger lands on a link whether it can be seen or not.
      const lands = at.taps !== "none" && (big(box, FINGER) || at.moving) && (picture !== null || !at.link || underCover(at, box) !== "hidden");
      if (picture === null && !lands) return;
      const uses = at.name === "img" && own.read(node, "usemap");
      if (uses) mapped.set(uses.replace(/^[^#]*#/, ""), { box, rank: picture || DOUBTFUL });
      if (at.link) note(at.link, box.top, picture || DOUBTFUL);
    });
    pseudos.forEach(({ at, boxes: [box] }) => { if (at.link && big(box, FINGER)) note(at.link, Math.max(box.top, 0), DOUBTFUL); });
    const maps = new Map();     // of two maps with one name, a browser takes the first
    own.all(inside, "map").forEach((map) => { const name = own.read(map, "name"); if (!maps.has(name)) maps.set(name, map); });
    const taps = new Map();     // and of two links on one spot of a picture as well
    targets.forEach((target, link) => {
      if (own.name(link) !== "area") return;
      const [name] = [...maps].find(([, map]) => climbs(link, map)) || [];
      const under = mapped.get(name);
      const part = under && partOf(link);
      if (!part) return;
      const picture = { left: 0, top: 0, right: under.box.right - under.box.left, bottom: under.box.bottom - under.box.top };
      const spot = overlap(part, picture), before = taps.get(name) || [];
      const clear = !part.odd && big(spot, FINGER) && !before.some((other) => big(overlap(other, spot), 1));
      taps.set(name, [...before, spot]);
      note(link, under.box.top + Math.max(part.top, 0), clear ? under.rank : DOUBTFUL);
    });

    // An email is read from top to bottom, whatever order its parts are written in.
    const inOrder = (list) => list.map((one) => ({ ...one, screen: Math.floor(one.top / SCREEN) })).sort((a, b) => a.screen - b.screen);
    const links = new Map();
    inOrder([...targets.keys()].filter((link) => found.has(link)).map((link) => ({ link, ...found.get(link) })))
      .forEach(({ link, rank }) => links.set(targets.get(link), Math.max(rank, links.get(targets.get(link)) || 0)));
    const told = (list) => Array.from(squeeze(list.map(({ index, gap, words }, at) => (
      GAPS[at && list[at - 1].index !== index - 1 ? Math.max(gap, 3) : gap] + words)).join("")));
    const read = inOrder(inWholeWords(pieces));
    const words = (...ranks) => told(read.filter((piece) => ranks.includes(piece.rank)));
    const urls = (...ranks) => [...links.keys()].filter((url) => ranks.includes(links.get(url)));
    return { text: share(words, MAX_TEXT, ["\n"], wholeWords).join("").trim(), links: share(urls, MAX_LINKS, [], (list, most) => list.slice(0, most)) };

    // ---- the parts of it: where everything is

    /** Where an element is, what cuts it off, and what lies behind it. */
    function place(node, up) {
      const name = own.name(node);
      const looks = getComputedStyle(node);
      const link = targets.has(node) ? node : up.link;
      const above = up === start ? null : up;
      if (up.gone || looks.display === "none" || up.shut === "all" || (up.shut === "details" && name !== "summary")) return { gone: true, above };
      const shut = looks.contentVisibility === "hidden" ? "all" : name === "details" && own.read(node, "open") === null ? "details" : "";
      // What moves by itself is somewhere else, or looks different, a moment later.
      const moving = up.moving || !["none", "", undefined].includes(looks.animationName) || name === "marquee";
      // It has no box of its own: only what letters inherit counts.
      if (looks.display === "contents") {
        const bare = { ...up, name, looks, taps: looks.pointerEvents, shaped: false, over: null, link, shut, moving, above, node };
        drawnParts.forEach((part) => pseudoOf({ ...bare, odd: true }, null, getComputedStyle(node, part)));
        return bare;
      }

      const inline = looks.display === "inline";
      const html = own.space(node) === "http://www.w3.org/1999/xhtml";
      const box = own.box(node);
      const turned = inline ? {} : turnOf(looks);
      // How much bigger the element is on the screen than it says itself.
      const full = html && !inline ? [own.outerWidth(node), own.outerHeight(node)] : [0, 0];
      const ratio = [full[0] ? box.width / full[0] : up.ratio[0], full[1] ? box.height / full[1] : up.ratio[1]];
      const filter = looks.filter || "none";
      const others = filter.replace(/opacity\([^()]*\)/g, "").trim();
      const seeThrough = [...filter.matchAll(/opacity\(([\d.]+)(%?)\)/g)].reduce((sum, [, value, percent]) => sum * value / (percent ? 100 : 1), 1);
      const contained = /paint|strict|content/.test(looks.contain || "") || looks.contentVisibility === "auto";
      const set = (value) => !["none", "", undefined].includes(value);
      const holdsFixed = turned.moved || filter !== "none" || set(looks.perspective) || set(looks.backdropFilter) || contained
        || /layout/.test(looks.contain || "") || /transform|filter|perspective|translate|rotate|scale/.test(looks.willChange || "");
      const holds = holdsFixed || looks.position !== "static";
      const at = { node, name, looks, taps: looks.pointerEvents, paint: null, link, shut, moving, above, ratio, afloat: up.afloat, layers: up.layers,
        around: looks.position === "fixed" ? up.fixed : looks.position === "absolute" ? up.absolute : up.flow,
        alpha: up.alpha * Number(looks.opacity) * seeThrough,
        scale: up.scale * (turned.scale || 1),
        // Its colours or its shape on the screen are not what they say.
        odd: up.odd || turned.odd || Number(looks.zIndex) < 0 || !["none", ""].includes(others) || !["normal", undefined].includes(looks.mixBlendMode)
          || set(looks.maskImage || looks.webkitMaskImage) || set(looks.webkitMaskBoxImageSource),
        askew: up.askew || Boolean(turned.odd),
        whole: box,
        stuck: up.stuck,        // the boxes it stays put in while they scroll
        inked: up.inked,
        drawn: up.drawn || name === "svg",
        thick: up.thick,        // lines through and under words that are thick enough to cover them, or to stand behind them
        first: up.first || firstParts.some((part) => ["color", "fontSize", "backgroundColor"].some((way) => getComputedStyle(node, part)[way] !== looks[way])),
        block: /^(inline|ruby)/.test(looks.display) ? up.block : node };
      if (!["none", undefined].includes(looks.cssFloat) || ["absolute", "fixed"].includes(looks.position)) at.afloat = node;
      if (looks.position === "sticky" && at.around.lane) at.stuck = [...up.stuck, at.around.lane];
      if (/line/.test(looks.textDecorationLine || "") && parseFloat(looks.textDecorationThickness) > 3) at.thick = [...up.thick, looks.textDecorationColor];
      at.paragraph = at.block === node ? name === "p" : up.paragraph;

      const shape = shapeOf(looks, box, ratio, at.askew, full);
      // A browser can get a shape wrong on what it only draws once that comes into view.
      if (shape.odd || (looks.clipPath !== "none" && own.read(node, helper.drawn) !== null)) at.odd = at.shaped = true;
      if (shape.box) at.around = meet(at.around, shape.box);
      const kept = (area) => (shape.box ? meet(area, shape.box) : area);
      at.flow = at.around;
      at.absolute = holds ? at.around : kept(up.absolute);
      at.fixed = holdsFixed ? at.around : kept(up.fixed);
      // What spills out of the whole page can be scrolled to, so the page cuts nothing off.
      const whole = node === root || (name === "body" && getComputedStyle(root).overflowX === "visible");
      const cut = !inline && !whole && windowOf(node, looks, box, ratio, contained, html && !at.askew);
      if (cut) {
        at.flow = meet(at.flow, cut.rest);
        // What a box can scroll to shows in the part of the box that does, wherever it lies now.
        const { left, top, right, bottom } = at.flow.reach;
        if (cut.wide || cut.high) at.flow.lane = { at, window: at.flow.reach, wide: cut.wide || [0, 0], high: cut.high || [0, 0], up: at.flow.lane, deep: at.flow.lane ? at.flow.lane.deep + 1 : 1, over: null, sticky: null };
        at.flow.reach = { ...at.flow.reach, ...(cut.wide && right - left > SMALLEST && { left: left - cut.wide[0], right: right + cut.wide[1] }),
          ...(cut.high && bottom - top > SMALLEST && { top: top - cut.high[0], bottom: bottom + cut.high[1] }) };
        if (holds) at.absolute = at.flow;
        if (holdsFixed) at.fixed = at.flow;
      }
      at.holder = holds ? { box, looks } : up.holder;
      // The colour of <body> fills the whole page, unless <html> has one.
      const everywhere = node === root || (name === "body" && !up.layers && up.above === null);
      const placed = html && !inline && !at.askew && !everywhere && !/^table-(row|column|header|footer)/.test(looks.display);
      const paint = at.paint = looks.visibility === "visible" ? paintOf(name, looks, { box, ratio, size: inline || !html ? [NaN, NaN] : full, scale: at.scale, placed }) : null;
      // Letters can be painted in the background of what they are in. What is painted over that hides it again.
      if (paint && paint.letters) at.inked = [...up.inked, paint.letters];
      else if (up.inked.length) {
        const solid = paint && paint.colour && paint.colour[3] === 1 && !paint.maybe;
        if (solid) at.inked = [];
        else if ((paint && (paint.colour || paint.tiles.length || paint.unknown)) || holds || Number(looks.opacity) < 1) at.inked = [{ unknown: true }];
      }
      const round = roundOf(looks, box, ratio);
      if (paint || (round && cut)) {
        const boxes = inline ? [...own.boxes(node)] : [box];
        at.layers = { ...paint, tiles: paint ? paint.tiles : [], below: up.layers, round, inline, block: at.block, whole: box, lane: at.around.lane,
          full: boxes, reach: at.around.reach, boxes: everywhere ? null : boxes.map((one) => overlap(one, at.around.reach)),
          sides: ["Left", "Top", "Right", "Bottom"].map((way, nth) => (parseFloat(looks[`border${way}Width`]) || 0) * ratio[nth % 2]) };
      }
      drawnParts.forEach((part) => pseudoOf(at, box, getComputedStyle(node, part)));
      return at;
    }

    /** How an element is turned, moved or made bigger by its own styles. */
    function turnOf(looks) {
      const moves = [looks.transform, looks.scale, looks.rotate, looks.translate].map((value) => (["", undefined].includes(value) ? "none" : value));
      if (moves.every((value) => value === "none")) return {};
      const matrix = new DOMMatrixReadOnly(moves[0]);
      const sizes = moves[1] === "none" ? [1] : moves[1].split(/\s+/).map(Number);
      const straight = matrix.is2D && Math.abs(matrix.m12) < 1e-6 && Math.abs(matrix.m21) < 1e-6 && matrix.m11 >= 0 && matrix.m22 >= 0;
      return { moved: true, odd: !straight || moves[2] !== "none" || !sizes.every((size) => size >= 0),
        scale: Math.sqrt(Math.abs((matrix.m11 * matrix.m22 - matrix.m12 * matrix.m21) * sizes[0] * (sizes[1] ?? sizes[0]))) || 1e-9 };
    }

    /** The part of an element its content shows in, or null when it cuts nothing off. */
    function windowOf(node, looks, box, [across, along], contained, exact) {
      const cuts = (way) => contained || !["visible", undefined].includes(way);
      const [x, y] = [cuts(looks.overflowX), cuts(looks.overflowY)];
      if (!x && !y) return null;
      const open = { left: -Infinity, top: -Infinity, right: Infinity, bottom: Infinity };
      const inner = exact ? { left: box.left + own.borderLeft(node) * across, top: box.top + own.borderTop(node) * along,
        width: own.width(node) * across, height: own.height(node) * along } : box;
      // `overflow: clip` can leave a margin around the box.
      const extra = (way) => (way === "clip" ? Math.max(0, ...numbersIn(looks.overflowClipMargin)) : 0);
      const [beside, above] = [extra(looks.overflowX) * across, extra(looks.overflowY) * along];
      const rest = { ...open, ...(x && { left: inner.left - beside, right: inner.left + inner.width + beside }),
        ...(y && { top: inner.top - above, bottom: inner.top + inner.height + above }) };
      // A box somebody can scroll shows all it holds, unless it is too small to notice.
      const [sideways, down] = [looks.overflowX, looks.overflowY].map((way, nth) => /auto|scroll/.test(way) && [inner.width, inner.height][nth] > SMALLEST);
      if (!sideways && !down) return { rest, wide: null, high: null };
      // How far, in px: back to what comes before, and on to what comes after. The browser
      // knows, whichever way the box runs, so it is asked to go as far as it can and back.
      if (!exact) return { rest, wide: sideways && [WIDEST, WIDEST], high: down && [Infinity, Infinity] };
      const [left, top] = [own.scrolledX(node), own.scrolledY(node)];
      const [first, last] = [-1e7, 1e7].map((far) => {
        scrollTo(node, sideways ? far : left, down ? far : top);
        return [own.scrolledX(node), own.scrolledY(node)];
      });
      scrollTo(node, left, top);
      const wide = sideways && [(left - first[0]) * across, (last[0] - left) * across];
      const high = down && [(top - first[1]) * along, (last[1] - top) * along];
      return { rest, wide, high };
    }

    function scrollTo(node, left, top) { own.scroll(node, { left, top, behavior: "instant" }); }

    /** What `clip` and `clip-path` leave of an element. `odd`: we can't tell exactly. */
    function shapeOf(looks, border, by, turned, full) {
      const path = looks.clipPath || looks.webkitClipPath || "none";
      const old = ["absolute", "fixed"].includes(looks.position) && /^rect\((.*)\)$/.exec(looks.clip || "");
      if (path === "none" && !old) return {};
      const nothing = { box: { left: 0, top: 0, right: 0, bottom: 0 } };
      const [, kind, inner, after] = /^([a-z-]+)\((.*)\)\s*([a-z-]*)$/.exec(path) || [];
      // Of a turned element we only know the size, which still says when a shape is empty.
      const [across, along] = turned ? [1, 1] : by;
      const box = boxFor(after, looks, turned ? { left: 0, top: 0, width: full[0], height: full[1] } : border, [across, along]);
      // A length, in px on the screen: "10px", "50%" or "calc(50% + 1px)".
      const px = (value, size, by) => {
        const sum = (/^calc\(([^()]*)\)$/.exec(value || "") || [null, value || ""])[1].replace(/([+-]) /g, "$1").trim().split(/\s+/);
        return sum.reduce((all, one) => all + (/^[+-]?[\d.]+(e-?\d+)?(px|%)?$/.test(one) ? parseFloat(one) * (one.endsWith("%") ? size / 100 : by) : NaN), 0);
      };
      const words = (value) => value.match(/[a-z-]*\([^()]*\)|[^\s,]+/g) || [];
      const from = ({ left, top, right, bottom }) => ({ left: box.left + left, top: box.top + top, right: box.left + right, bottom: box.top + bottom });
      const fromBorder = ({ left, top, right, bottom }) => ({ left: border.left + left, top: border.top + top, right: border.left + right, bottom: border.top + bottom });
      let area = null, odd = path !== "none";
      if (kind === "inset") {
        const [edges, corners] = inner.split(/\s*round\s*/);
        const [a, b = a, c = a, d = b] = words(edges);
        const [top, right, bottom, left] = [px(a, box.height, along), px(b, box.width, across), px(c, box.height, along), px(d, box.width, across)];
        if (![top, right, bottom, left].some(Number.isNaN)) {
          area = { left, top, right: box.width - right, bottom: box.height - bottom };
          odd = Boolean(corners);
        }
      } else if (kind === "polygon") {
        const points = inner.replace(/^(nonzero|evenodd),/, "").split(",").map(words).map(([x, y]) => [px(x, box.width, across), px(y, box.height, along)]);
        area = around(points);
        // All its points on one line leave nothing.
        const [first, ...more] = points;
        const second = more.find(([x, y]) => x !== first[0] || y !== first[1]) || first;
        if (area && more.every(([x, y]) => Math.abs((second[0] - first[0]) * (y - first[1]) - (second[1] - first[1]) * (x - first[0])) < 1)) return nothing;
      } else if (kind === "circle" || kind === "ellipse") {
        const [sizes, middle = ""] = inner.split(/\s*\bat\s+/);
        const [x = "50%", y = "50%"] = words(middle);
        const [left, top] = [px(x, box.width, across), px(y, box.height, along)];
        const edges = [[left, box.width - left], [top, box.height - top]].map((pair) => pair.map(Math.abs));
        const radius = (value, nth) => {
          if (/side$/.test(value)) return Math[value.startsWith("closest") ? "min" : "max"](...(kind === "circle" ? edges.flat() : edges[nth]));
          return px(value, kind === "circle" ? Math.hypot(box.width, box.height) / Math.SQRT2 : [box.width, box.height][nth], [across, along][nth]);
        };
        const [one = "closest-side", two = kind === "circle" ? one : "closest-side"] = words(sizes);
        const [wide, high] = [radius(one, 0), radius(two, 1)];
        if (![left, top, wide, high].some(Number.isNaN)) area = { left: left - wide, top: top - high, right: left + wide, bottom: top + high };
      } else if (kind === "path") {
        const drawing = (/["'](.*)["']/.exec(inner) || ["", ""])[1];
        if (!/[lhvcsqta]/i.test(drawing)) return nothing;
        // Only when every number is a place, and not a step from the one before.
        const numbers = numbersIn(drawing);
        if (!/[a-zA-Z]/.test(drawing.replace(/[MLCSQTZe]/g, "")) && numbers.length % 2 === 0) {
          area = around(numbers.flatMap((x, nth) => (nth % 2 ? [] : [[x * across, numbers[nth + 1] * along]])));
        }
      }
      if (area && !(area.right - area.left > 0.01 && area.bottom - area.top > 0.01) && !(turned && !full[0])) return nothing;
      if (area && turned) area = null, odd = true;
      area = area && from(area);
      if (old) {
        const [top, right, bottom, left] = old[1].split(/[\s,]+/).map(parseFloat);
        const edge = (value, size, usual) => (Number.isNaN(value) ? usual : value * size);
        const cutBox = fromBorder({ left: edge(left, by[0], -Infinity), top: edge(top, by[1], -Infinity), right: edge(right, by[0], Infinity), bottom: edge(bottom, by[1], Infinity) });
        area = area ? overlap(area, cutBox) : cutBox;
      }
      return { box: area, odd };
    }

    /** The box of an element that the numbers of a shape are counted in. */
    function boxFor(name, looks, border, by) {
      const ways = { "margin-box": [["margin", -1]], "padding-box": [["border", 1]], "content-box": [["border", 1], ["padding", 1]], "fill-box": [["border", 1], ["padding", 1]] }[name] || [];
      const [top, right, bottom, left] = ["Top", "Right", "Bottom", "Left"].map((side, nth) => ways.reduce((sum, [way, sign]) => (
        sum + sign * (parseFloat(looks[`${way}${side}${way === "border" ? "Width" : ""}`]) || 0) * by[(nth + 1) % 2]), 0));
      return { left: border.left + left, top: border.top + top, width: border.width - left - right, height: border.height - top - bottom };
    }

    /** The box around some points, or null when one of them isn't known. */
    function around(points) {
      const xs = points.map(([x]) => x), ys = points.map(([, y]) => y);
      return [...xs, ...ys].some((one) => !Number.isFinite(one)) ? null
        : { left: Math.min(...xs), top: Math.min(...ys), right: Math.max(...xs), bottom: Math.max(...ys) };
    }

    /** What a style sheet draws before or after an element. It can lie anywhere on
     *  the page, so where we can't work that out it counts as everywhere. */
    function pseudoOf(at, box, looks) {
      if (["none", "normal", "", undefined].includes(looks.content) || looks.display === "none" || looks.visibility !== "visible") return;
      const worded = !/^(["'])\s*\1$/.test(looks.content);
      const px = (way) => parseFloat(looks[way]);
      const inside = (way, ...sides) => px(way) + (looks.boxSizing === "border-box" ? 0 : sides.reduce((all, side) => all + (px(side) || 0), 0));
      const size = [inside("width", "paddingLeft", "paddingRight"), inside("height", "paddingTop", "paddingBottom")];
      const paint = Number(looks.opacity) > 0 ? paintOf("", looks, { size, scale: at.scale }) || (worded ? { unknown: true, tiles: [] } : null) : null;
      const sum = (...ways) => ways.reduce((all, way) => all + (px(way) || 0), 0);
      const outer = looks.boxSizing === "border-box" ? [0, 0] : [sum("paddingLeft", "paddingRight", "borderLeftWidth", "borderRightWidth"),
        sum("paddingTop", "paddingBottom", "borderTopWidth", "borderBottomWidth")];
      const [wide, high] = [(px("width") + outer[0]) * at.ratio[0], (px("height") + outer[1]) * at.ratio[1]];
      let place = { left: -Infinity, top: -Infinity, right: Infinity, bottom: Infinity };
      const stays = !at.odd && !at.moving && !turnOf(looks).moved && ["none", "", undefined].includes(looks.animationName);
      if (stays && looks.position === "absolute" && wide >= 0 && high >= 0) {
        const { box: held, looks: holder } = at.holder;
        const left = held.left + ((parseFloat(holder.borderLeftWidth) || 0) + px("left") + (px("marginLeft") || 0)) * at.ratio[0];
        const top = held.top + ((parseFloat(holder.borderTopWidth) || 0) + px("top") + (px("marginTop") || 0)) * at.ratio[1];
        if (Number.isFinite(left + top)) place = { left, top, right: left + wide, bottom: top + high };
      } else if (stays && looks.position === "static" && !(wide > box.width + 1) && !(high > box.height + 1)
        && ["marginLeft", "marginTop", "marginRight", "marginBottom"].every((way) => !(px(way) < 0))) {
        place = worded ? grown(box, parseFloat(looks.fontSize) || 0) : box;
      }
      const area = looks.position === "fixed" ? at.fixed : looks.position === "absolute" ? at.absolute : at.flow;
      pseudos.push({ at, paint, lane: area.lane, boxes: [overlap(place, area.reach)] });
    }

    // ---- the parts of it: colours

    /** What an element paints behind its content and around it, or null. `unknown`: with colours
     *  we can't tell. `letters`: its background, when that only shows in the letters in it. */
    function paintOf(name, looks, area) {
      const colour = colourOf(looks.backgroundColor);
      const { tiles, colourless } = tilesOf(looks, area);
      const shadow = looks.boxShadow || "none";
      const sides = ["Left", "Top", "Right", "Bottom"];
      const border = sides.some((way) => parseFloat(looks[`border${way}Width`]) > 0 && (colourOf(looks[`border${way}Color`]) || [0, 0, 0, 1])[3] > 0);
      const framed = !["none", "", undefined].includes(looks.borderImageSource);
      const outline = !["none", "", undefined].includes(looks.outlineStyle) && parseFloat(looks.outlineWidth) > 0;
      const clips = listed(looks.webkitBackgroundClip || looks.backgroundClip || "border-box");
      const lettered = clips.every((clip) => clip === "text") && (colour === null || colour[3] > 0 || tiles.length > 0);
      const unknown = (colour === null && !lettered) || /inset/.test(shadow) || framed || (outline && parseFloat(looks.outlineOffset) < 0)
        || !["none", "", undefined].includes(looks.backdropFilter)
        || (["button", "input", "select", "textarea", "progress", "meter"].includes(name) && ![undefined, "none"].includes(looks.appearance || looks.webkitAppearance));
      const far = (value) => numbersIn(coloursIn(value).rest).reduce((sum, one) => sum + Math.abs(one), 0);
      const spill = (shadow === "none" ? 0 : far(shadow)) + (outline ? far(`${looks.outlineWidth} ${looks.outlineOffset}`) : 0)
        + (framed ? far(looks.borderImageOutset) * 16 : 0) + (/drop-shadow/.test(looks.filter || "") ? far(looks.filter) * 2 : 0);
      if (!(colour && colour[3] > 0) && !tiles.length && !unknown && !border && !spill && !lettered) return null;
      const paint = { colour: colour && colour[3] > 0 ? colour : null, tiles, unknown, border, spill, letters: null,
        maybe: colourless || !clips.every((clip) => /^(border|padding)-box$/.test(clip)) };
      if (!lettered) return paint;
      let colours = [colour || [0, 0, 0, 0]];
      [...tiles].reverse().forEach(({ shades, whole }) => {
        const painted = shades.flatMap((shade) => colours.map((low) => onto(shade, low)));
        colours = (whole ? painted : [...colours, ...painted]).slice(0, 65);
      });
      return { ...paint, colour: null, tiles: [], maybe: false,
        letters: { colours, unknown: colour === null || colourless || colours.length > 64 || tiles.some((tile) => tile.unknown) } };
    }

    /** The background pictures and gradients of an element that paint anything. `spot`: the
     *  only part of the page one paints on, when we know. `whole`: it fills all of its box.
     *  `colourless`: some browsers leave out the colour under them as well. */
    function tilesOf(looks, { box, ratio, size, scale, placed }) {
      const images = looks.backgroundImage || "none";
      if (images === "none") return { tiles: [], colourless: false };
      const [sizes, places, repeats, origins, stays] = [looks.backgroundSize, looks.backgroundPosition, looks.backgroundRepeat, looks.backgroundOrigin, looks.backgroundAttachment]
        .map((value) => listed(value).map((one) => listed(one, " ")));
      let colourless = false;
      const tiles = listed(images).flatMap((image, nth, list) => {
        if (image === "none") return [];
        const of = (list) => list[nth % list.length];
        const { colours: shades, rest } = coloursIn(image);
        const known = shades.length > 0 && shades.length <= 16 && !shades.includes(null) && !rest.replace(GRADIENT, "");
        const origin = placed && boxFor(of(origins)[0], looks, box, ratio);
        const room = origin ? [origin.width / ratio[0], origin.height / ratio[1]] : size;
        const [wide, high = "auto"] = of(sizes);
        const long = [wide, high].map((one, way) => (/^(auto|cover|contain|)$/.test(one) ? null : lengthOf(one, room[way])));
        const [spread, down = spread] = of(repeats), once = [["no-repeat", "repeat-y"].includes(spread), ["no-repeat", "repeat-x"].includes(down)];
        // No browser paints what is smaller than this. Safari and Firefox can take one that repeats
        // for something that covers the colour under it, and then paint neither.
        if (long.some((one) => one !== null && one * Math.max(1, scale) < 1 / 64)) {
          colourless = nth === list.length - 1 && !once.every(Boolean);
          return [];
        }
        const tile = { shades: known ? shades : [], unknown: !known, whole: known && !long.some((one) => one !== null), spot: null };
        if (origin && once.some(Boolean) && of(places).length === 2 && of(stays)[0] === "scroll") {
          const [left, right, top, bottom] = [0, 1].flatMap((way) => {
            // A gradient without a size of its own takes all of the room, a picture has one we don't know.
            const own = long[way] ?? (known ? room[way] : NaN);
            const from = lengthOf(of(places)[way], room[way] - own) * ratio[way];
            const start = way ? origin.top : origin.left;
            return once[way] && Number.isFinite(from + own) ? [start + from, start + from + own * ratio[way]] : [-Infinity, Infinity];
          });
          tile.spot = grown({ left, top, right, bottom }, 2);
        }
        return [tile];
      });
      return { tiles, colourless };
    }

    /** A length in px, of which % means a part of `all`, or NaN. The browser does the sums of calc(), min() and so on. */
    function lengthOf(value, all) {
      const plain = /^(-?[\d.]+(?:e-?\d+)?)(px|%)$/.exec(value);
      if (plain) return Number(plain[1]) && Number(plain[1]) * (plain[2] === "%" ? all / 100 : 1);
      if (!(all >= 0) || !/^[a-z]+\(/.test(value)) return NaN;
      const asked = `${value} ${all}`;
      if (!lengths.has(asked)) {
        compared += 1000;
        const [outer, inner] = [document.createElement("div"), document.createElement("div")];
        outer.style.cssText = `position:fixed;left:0;top:0;visibility:hidden;width:${all}px`;
        inner.style.marginLeft = value;
        outer.append(inner);
        document.body.append(outer);
        lengths.set(asked, inner.style.marginLeft ? inner.getBoundingClientRect().left - outer.getBoundingClientRect().left : NaN);
        outer.remove();
      }
      return lengths.get(asked);
    }

    /** One colour painted on another, which can be see-through as well. */
    function onto(top, low) {
      const alpha = top[3] + low[3] * (1 - top[3]);
      return alpha ? [...[0, 1, 2].map((i) => (top[i] * top[3] + low[i] * low[3] * (1 - top[3])) / alpha), alpha] : [0, 0, 0, 0];
    }

    /** The values in a list, cut at its commas (or spaces), but not at one in brackets or quotes. */
    function listed(value, at = ",") {
      const list = [""];
      let deep = 0, quote = "";
      for (const [letter] of String(value || "").matchAll(/\\[^]|[^]/g)) {
        if (letter === at && !deep && !quote) { list.push(""); continue; }
        if (quote) quote = letter === quote ? "" : quote;
        else if (letter === '"' || letter === "'") quote = letter;
        else if (letter === "(") deep++;
        else if (letter === ")") deep--;
        list[list.length - 1] += letter;
      }
      return list.map((one) => one.trim());
    }

    /** The colours in a value, as numbers, and what else it says. */
    function coloursIn(value) {
      const colours = [];
      const rest = String(value || "").replace(/\b(?:rgba?|hsla?|hwb|(?:ok)?lab|(?:ok)?lch|color(?:-mix)?|light-dark)\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)/g,
        (colour) => { colours.push(colourOf(colour)); return " "; });
      return { colours, rest };
    }

    /** Behind a corner that is cut round, or not. */
    function roundOf(looks, box, ratio) {
      const sizes = ["TopLeft", "TopRight", "BottomRight", "BottomLeft"].map((way) => looks[`border${way}Radius`] || "0px");
      if (sizes.every((size) => /^0(px|%)?( 0(px|%)?)?$/.test(size))) return null;
      const most = new Set(sizes).size === 1 ? 2 : 1;
      return [["width", 0], ["height", 1]].map(([way, nth]) => Math.min(Math.min(box.width, box.height) / (sizes.some((size) => size.includes("%")) ? 1 : most),
        Math.max(...sizes.map((size) => { const one = size.split(" ")[nth] || size.split(" ")[0]; return parseFloat(one) * (one.endsWith("%") ? box[way] / 100 : ratio[nth]); }))));
    }

    /** Where a line shows for what is outside the boxes it scrolls in, up to the lane `to`: where it
     *  is, or anywhere in the window it has to be scrolled into. With `far`, also anywhere it can be. */
    function shownIn(line, lane, to, far = false) {
      let area = line;
      for (let one = lane; one && !within(to, one); one = one.up) {
        const { wide, high } = one;
        if (holds(one.window, area)) {
          if (far && (wide.some(Boolean) || high.some(Boolean))) {
            area = overlap({ left: area.left - wide[1], right: area.right + wide[0], top: area.top - high[1], bottom: area.bottom + high[0] }, one.window);
          }
          continue;
        }
        const { left, top, right, bottom } = grown(one.window, -1);
        area = { ...area, ...((area.left < left || area.right > right) && { left, right }), ...((area.top < top || area.bottom > bottom) && { top, bottom }) };
      }
      return area;
    }

    /** Every colour that can be behind a line of words, going down until nothing shines through. */
    function behind(at, words, lane, leaf, far = false) {
      const over = [];
      let [unknown, vague, bare] = [false, false, true];
      for (let layer = at.layers; layer && bare; layer = layer.below) {
        compared++;
        let maybe = layer.maybe || (layer.inline && layer.block !== at.block);
        const line = shownIn(words, lane, layer.lane, far);
        const tiles = layer.tiles.filter(({ spot }) => !spot || touches(spot, line));
        if (layer.boxes) {
          const nth = layer.boxes.findIndex((box) => holds(box, line)), under = nth >= 0;
          const touched = under || layer.boxes.some((box) => touches(box, line));
          if (!touched) {
            if (layer.spill && layer.full.some((box) => touches(overlap(grown(box, layer.spill), layer.reach), line))) unknown = true;
            continue;
          }
          if (!leaf && line === words && (!under || tiles.some(({ spot }) => spot && !holds(spot, line)))) return { mixed: true };
          // A border is on the edge of the whole box, also when only a part of that shows.
          const [left, top, right, bottom] = layer.sides, edge = layer.full[nth];
          if (layer.border && !(under && holds({ left: edge.left + left, top: edge.top + top, right: edge.right - right, bottom: edge.bottom - bottom }, line))) unknown = true;
          // What scrolls passes the middle, where no corner is.
          maybe = maybe || !under || Boolean(layer.round && line === words && cornered(layer.whole, layer.round, line));
        }
        const shades = tiles.flatMap((tile) => tile.shades);
        unknown = unknown || Boolean(layer.unknown) || tiles.some((tile) => tile.unknown);
        vague = vague || maybe || shades.length > 0;
        over.push({ ...layer, shades, maybe });
        if (layer.colour && layer.colour[3] === 1 && !maybe) bare = false;
      }
      const mixed = (top, low) => [0, 1, 2].map((i) => top[i] * top[3] + low[i] * (1 - top[3]));
      let colours = [[255, 255, 255]];
      for (const { colour, shades, maybe } of over.reverse()) {
        // With too many to follow, it is as good as unknown.
        if (unknown || colours.length > 64) return { colours: [], unknown: true };
        const plain = colour ? colours.map((low) => mixed(colour, low)) : colours;
        colours = [...(maybe && colour ? colours : []), ...plain, ...shades.flatMap((shade) => plain.map((low) => mixed(shade, low)))];
        compared += colours.length;
      }
      return { colours, unknown, vague, bare };
    }

    /** Is this lane the other one, or in it? */
    function within(lane, other) {
      while (lane && lane.deep > (other ? other.deep : 0)) { lane = lane.up; compared++; }
      return lane === other;
    }

    /** Where something can show, seen from a lane: a box that scrolls keeps what it holds in its window. */
    function inLane({ box, lane: from }, lane) {
      let area = box;
      for (let one = from; one && !within(lane, one); one = one.up) area = overlap(area, one.window);
      return area;
    }

    /** What else paints where a line of words is: everything that isn't around the
     *  words themselves, other words included. It can lie behind them or on top. */
    function besides(node, at, line, leaf, far = false) {
      if (!painted) {
        painted = { all: [], stuck: [], rows: new Map(), tall: [] };
        const put = (one) => one.boxes.forEach((box) => {
          if (!(box.right > box.left && box.bottom > box.top)) return;
          const item = { ...one, box };
          painted.all.push(item);
          if ((one.by || one.stuckTo).stuck.length) painted.stuck.push(item);
          const [first, last] = [Math.floor(box.top / ROW), Math.floor(box.bottom / ROW)];
          if (last - first > 40) painted.tall.push(item);
          else for (let row = first; row <= last; row++) painted.rows.get(row)?.push(item) || painted.rows.set(row, [item]);
        });
        const shows = (other) => other.looks.visibility === "visible" && other.alpha >= 0.02;
        places.forEach((other, element) => {
          if (other.gone || other.looks.display === "contents" || !shows(other)) return;
          const shape = other.drawn || ["img", "canvas", "video"].includes(other.name);
          const paint = shape ? { unknown: true, tiles: [], spill: other.drawn ? parseFloat(other.looks.strokeWidth) || 0 : 0 } : other.paint;
          if (!paint) return;
          // A column of a table paints behind cells that aren't inside it.
          let holder = other;
          while (/^table-column/.test(other.looks.display) && holder.above && !/table$/.test(holder.looks.display)) holder = holder.above;
          const boxes = other.looks.display === "inline" ? [...own.boxes(element)] : [own.box(holder.node)];
          const { reach, lane } = other.around;
          if (paint.colour || paint.unknown || paint.border || paint.spill) {
            put({ other, by: other, ...paint, shades: [], lane, boxes: boxes.map((box) => overlap(grown(box, (paint.spill || 0) * Math.max(...other.ratio)), reach)) });
          }
          paint.tiles.forEach(({ shades, unknown, spot }) => put({ other, by: other, colour: null, shades, unknown, lane, boxes: boxes.map((box) => overlap(spot ? overlap(box, spot) : box, reach)) }));
        });
        pseudos.forEach(({ at: by, paint, lane, boxes }) => { if (paint && !by.gone) put({ stuckTo: by, ...paint, shades: [], unknown: true, lane, boxes: boxes.map((box) => grown(box, paint.spill || 0)) }); });
        texts.forEach(({ node: words, at: other, boxes }) => {
          const colour = colourOf(other.looks.webkitTextFillColor || other.looks.color);
          const inked = other.inked.length > 0;
          if (!other.gone && shows(other) && !other.shut && (inked || !(colour && colour[3] < 0.02))) put({ words, by: other, colour, unknown: inked, shades: [], lane: other.flow.lane, boxes: boxes.map((box) => overlap(grown(box, -1), other.flow.reach)) });
        });
      }
      const nearTo = (area) => {
        const [first, last] = [Math.floor(area.top / ROW), Math.floor(area.bottom / ROW)];
        const near = new Set(last - first <= 40 ? painted.tall : painted.all);
        if (last - first <= 40) for (let row = first; row <= last; row++) (painted.rows.get(row) || []).forEach((one) => near.add(one));
        compared += near.size;
        return [...near];
      };
      const lane = at.name && node ? at.flow.lane : at.around.lane;
      const apart = ({ other, words }) => words !== (node || at) && !(other && other.number <= at.number && at.number <= other.last);
      // The line scrolls along with what is in its own box. For what is around that box it
      // stays where it is, or it takes a scroll and can end up under anything that lies over
      // the window it then shows in. The same goes for every box around that one, and for
      // what stays put in a box that scrolls.
      const others = [];
      const beside = nearTo(line).filter((one) => touches(one.box, line) && apart(one));
      const above = (thing) => others.push({ ...thing, spot: thing.box, box: line, over: true });
      for (let one = lane, inner = null; ; inner = one, one = one.up) {
        const area = shownIn(line, lane, one, far);
        const moves = Boolean(one) && (!holds(one.window, area) || (far && (one.wide.some(Boolean) || one.high.some(Boolean))));
        const here = (thing) => within(thing.lane, one) && !(inner && within(thing.lane, inner));
        const stays = (thing) => moves && (thing.by || thing.stuckTo).stuck.includes(one);
        if (area === line) others.push(...beside.filter((thing) => here(thing) && !stays(thing)).map((thing) => ({ ...thing, box: inLane(thing, one) })).filter(({ box }) => touches(box, line)));
        else {
          inner.over = inner.over || nearTo(inner.window).filter((thing) => here(thing) && touches(inLane(thing, one), grown(inner.window, -1)));
          compared += inner.over.length;
          inner.over.filter((thing) => apart(thing) && !stays(thing) && touches(inLane(thing, one), area)).forEach(above);
        }
        if (moves) {
          one.sticky = one.sticky || painted.stuck.filter((thing) => (thing.by || thing.stuckTo).stuck.includes(one));
          compared += one.sticky.length;
          one.sticky.filter(apart).forEach(above);
        }
        if (!one) break;
      }
      return !leaf && others.some(({ box }) => !holds(box, line)) ? null : others;
    }

    /** Is this in one colour, or in colours we know? Letters can bring more than their own. */
    function plain({ words, by, unknown, border, spill, colour, shades, over }) {
      if (over || unknown || border || spill || !by || by.odd || by.moving || ![colour, ...shades].some(Boolean)) return false;
      const looks = by.looks;
      return !words || (!by.first && !by.inked.length && !by.thick.length && looks.textShadow === "none" && !(parseFloat(looks.webkitTextStrokeWidth) > 0)
        && !/line/.test(looks.textDecorationLine || "") && ["none", "", undefined].includes(looks.textEmphasisStyle || looks.webkitTextEmphasisStyle)
        && !/[\p{Extended_Pictographic}\p{Regional_Indicator}\uFE0F\u20E3]/u.test(words.data));
    }

    /** Does all of this lie under an element, where the two meet? The browser knows
     *  what it paints on top, whatever style brought it there. It has to find the
     *  element first and the other one further down, or we aren't sure. */
    function allUnder(others, at, box, points) {
      return asking((top) => {
        const mine = (node) => { const found = places.get(node); return Boolean(found) && found.number >= at.number && found.number <= (at.drawn || at.name === "img" ? at.last : at.number); };
        if (!points.every(([x, y]) => mine(top(x, y)))) return false;
        return others.every(({ by, box: other }) => {
          if (by === at) return false;
          const both = overlap(other, box), x = (both.left + both.right) / 2, y = (both.top + both.bottom) / 2;
          if (!mine(top(x, y))) return false;
          const known = at.over = at.over || new Set();
          if (known.has(by)) return true;
          const skipped = [];
          let node = null;
          for (let deep = 0; deep < 12 && (node = top(x, y)) && node !== by.node; deep++) { own.write(node, helper.skip, ""); skipped.push(node); }
          skipped.forEach((one) => own.clear(one, helper.skip));
          if (node === by.node) known.add(by);
          return node === by.node;
        });
      });
    }

    /** Lets `ask` find out what lies on top at a point of the page. It scrolls there when it has to, and back. */
    function asking(ask) {
      // Getting ready costs more in a big email.
      if ((asked += places.size / 100) > MOST_ASKED) return ask(() => null);
      helper.on();
      const [across, down] = [view.scrollX, view.scrollY];
      try {
        return ask((x, y) => {
          if (++asked > MOST_ASKED) return null;
          const spot = () => [x - view.scrollX + across, y - view.scrollY + down];
          const inView = ([left, high]) => [left >= 0 && left < width, high >= 0 && high < SCREEN];
          const [beside, above] = inView(spot());
          if (!beside || !above) view.scrollTo({ left: beside ? view.scrollX : across + x - width / 2, top: above ? view.scrollY : down + y - SCREEN / 2, behavior: "instant" });
          return inView(spot()).every(Boolean) ? own.atPoint(inside, ...spot()) : null;
        });
      } finally {
        if (view.scrollX !== across || view.scrollY !== down) view.scrollTo({ left: across, top: down, behavior: "instant" });
      }
    }

    /** Does something lie over a line, or over a link or picture, in a box that scrolls?
     *  "hidden" when something solid does wherever the boxes are scrolled to, whatever put it
     *  there. "clear" when there is a place where nothing from outside its own box does, and
     *  "unsure" when we can't tell. What is in the element, up to number `last`, belongs to it:
     *  nothing for words, all of it for a link. Words that are `blank` have the colour of what
     *  is behind them, so without something over them they don't show either: "covered". */
    function coverOf(at, line, lane, things, blank = false, last = at.number) {
      const overs = things.filter(({ over }) => over);
      if (!lane) return overs.length ? "unsure" : "clear";
      const cover = overs.length ? scrolledTo(at, line, lane, overs, blank, last) : "clear";
      if (cover === "hidden" || overs.length === things.length) return cover;
      // What scrolls along with it can lie over it as well.
      return scrolledTo(at, line, lane, things, false, last, true) === "hidden" ? "hidden" : cover;
    }

    /** Scrolls a line through all of its windows, and looks what lies over it there. With
     *  `strict` it stops at the first place where that isn't something solid. */
    function scrolledTo(at, line, lane, things, blank, last, strict = false) {
      const lanes = [];
      for (let one = lane; one; one = one.up) lanes.push({ ...one, left: own.scrolledX(one.at.node), top: own.scrolledY(one.at.node) });
      // Where something is by now. What stands in a box that scrolls moves in it, while the box stays.
      const move = (box, by, its = null) => {
        const now = own.box(by.node), held = its && its.at === by && lanes.find((one) => one.at === by);
        const x = now.left - by.whole.left - (held ? (own.scrolledX(by.node) - held.left) * by.ratio[0] : 0);
        const y = now.top - by.whole.top - (held ? (own.scrolledY(by.node) - held.top) * by.ratio[1] : 0);
        return { left: box.left + x, top: box.top + y, right: box.right + x, bottom: box.bottom + y };
      };
      const back = () => lanes.forEach((one) => scrollTo(one.at.node, one.left, one.top));
      const [wide, high] = [line.right - line.left, line.bottom - line.top];
      const ways = [lanes.some((one) => one.wide.some(Boolean)), lanes.some((one) => one.high.some(Boolean))];
      // Half a line at a time. First where it is now, then spread over the window: the middle, the ends, and on between them.
      const steps = Math.ceil(lanes.reduce((sum, { window }) => sum + Math.max(ways[0] ? (window.right - window.left) / wide : 0, ways[1] ? (window.bottom - window.top) / high : 0), 0) * 2) + 1;
      const most = Math.min(steps, 60), spots = [null, 0.5, 0, 1];
      for (let parts = 4; spots.length <= most; parts *= 2) for (let nth = 1; nth < parts; nth += 2) spots.push(nth / parts);
      // The window a thing stays put in, counted from the inside. What a line passes in one window says nothing of the next.
      const windowIn = (thing) => {
        const nth = lanes.findIndex((one) => within(thing.around.lane, laneOf(one)));
        const level = nth < 0 ? lanes.length : nth;
        return Math.max(0, level < lanes.length && thing.stuck.includes(laneOf(lanes[level])) ? level : level - 1);
      };
      const laneOf = (one) => one.at.flow.lane;
      const windows = new Set();
      // A step costs more in a big email.
      const effort = 25 + places.size / 50;
      let covered = 0, seen = 0, full = true, bare = false;
      try {
        for (const spot of spots) {
          if ((asked += effort) > MOST_ASKED) return "unsure";
          back();
          if (spot !== null) {
            for (const one of lanes) {
              const now = move(line, at, lane), window = move(one.window, one.at);
              const by = (from, to, start, end) => from - (start + spot * (end - start - to + from));
              const [x, y] = [by(now.left, now.right, window.left, window.right) / one.at.ratio[0], by(now.top, now.bottom, window.top, window.bottom) / one.at.ratio[1]];
              if (x || y) scrollTo(one.at.node, own.scrolledX(one.at.node) + x, own.scrolledY(one.at.node) + y);
            }
          }
          // Of a line that is longer than its window, the part in it.
          const now = lanes.reduce((part, one) => overlap(part, move(one.window, one.at)), move(line, at, lane));
          const room = lanes.reduce(([x, y], { window }) => [Math.min(x, window.right - window.left), Math.min(y, window.bottom - window.top)], [wide, high]);
          if (now.right - now.left < room[0] - 2 || now.bottom - now.top < room[1] - 2) continue;
          seen++;
          const where = (thing) => move(thing.spot || thing.box, thing.by || thing.stuckTo, thing.lane);
          if (!things.some((thing) => touches(where(thing), now))) {
            if (!blank) return "clear";
            covered++;
            [full, bare] = [false, true];
            continue;
          }
          if (covered === seen - 1) {
            // Along its middle, and along both sides as well when no one thing lies over all of it.
            const tops = asking((top) => {
              const list = [], down = high > wide;
              const along = (side) => [0.02, 0.25, 0.5, 0.75, 0.98].every((part) => {
                const [x, y] = down ? [side, part] : [part, side];
                return list[list.push(solidAt(top, at, last, now.left + (now.right - now.left) * x, now.top + (now.bottom - now.top) * y)) - 1];
              });
              if (!along(0.5)) return null;
              const whole = list.every((one) => things.some((thing) => thing.by === one && holds(grown(where(thing), -1), now)));
              return whole || (along(0.04) && along(0.96)) ? list : null;
            });
            if (tops) {
              // What scrolls along with it stays over it.
              if (tops.every((one) => one.around.lane === lane && !one.stuck.includes(lane))) return "hidden";
              covered++;
              new Set(tops).forEach((one) => {
                const nth = windowIn(one), window = move(lanes[nth].window, lanes[nth].at);
                windows.add(nth);
                full = full && !(one.layers && one.layers.round) && things.some((thing) => thing.by === one && holds(where(thing), window));
              });
              // What fills all of the window every time doesn't need a look at each line of it.
              if (full && seen > 8) break;
            }
          }
          if (strict && covered < seen) return "unsure";
        }
      } finally {
        back();
      }
      if (!seen || covered < seen || windows.size > 1 || !(full || (steps === most && !(ways[0] && ways[1])))) return "unsure";
      return bare ? "covered" : "hidden";
    }

    /** The solid thing that lies over an element at this point, or null. */
    function solidAt(top, at, last, x, y) {
      const skipped = [];
      try {
        for (let deep = 0; deep < 12; deep++) {
          const node = top(x, y), found = node && places.get(node);
          if (!found || (found.number <= at.number && at.number <= found.last) || (found.number >= at.number && found.number <= last)) return null;
          const { paint } = found;
          if (paint && !paint.maybe && !found.odd && !found.moving && found.alpha >= 0.99
            && ((paint.colour && paint.colour[3] === 1) || paint.tiles.some(({ whole, shades }) => whole && shades.every((shade) => shade[3] === 1)))) return found;
          own.write(node, helper.skip, "");
          skipped.push(node);
        }
        return null;
      } finally {
        skipped.forEach((one) => own.clear(one, helper.skip));
      }
    }

    /** The same for a picture or a link: for all of it, or for its middle when it is bigger than its window. */
    function underCover(at, box) {
      const lane = at.around.lane;
      if (!lane || at.moving || !(box.right > box.left && box.bottom > box.top) || !Object.values(box).every(Number.isFinite)) return "clear";
      const [across, down] = [(box.left + box.right) / 2, (box.top + box.bottom) / 2];
      const middle = overlap(box, { left: across - FINGER / 2, right: across + FINGER / 2, top: down - FINGER / 2, bottom: down + FINGER / 2 });
      const fits = box.right - box.left <= lane.window.right - lane.window.left && box.bottom - box.top <= lane.window.bottom - lane.window.top;
      return coverOf(at, fits ? box : middle, lane, besides(null, at, box, true, true), false, at.last);
    }

    /** Does a shape we can't work out leave nothing of the words, links and pictures
     *  in an element? Only when a point on them finds them without the shape, and no
     *  point does with it. */
    function cutAway(at) {
      const inIt = (node) => { const found = places.get(node); return Boolean(found) && found.number >= at.number && found.number <= at.last; };
      const boxes = texts.filter((text) => inIt(text.at.node)).flatMap((text) => text.boxes);
      places.forEach((other, node) => { if (!other.gone && inIt(node) && (targets.has(node) || ["img", "svg"].includes(other.name))) boxes.push(own.box(node)); });
      const spots = function* () {
        for (const box of boxes) for (let y = box.top + 2; y < box.bottom; y += 4) for (let x = box.left + 2; x < box.right; x += 4) yield [x, y];
      };
      return asking((top) => {
        const finds = () => { for (const [x, y] of spots()) if (inIt(top(x, y))) return true; return false; };
        if (finds() || asked > MOST_ASKED) return false;
        own.write(at.node, helper.whole, "");
        try { return finds(); } finally { own.clear(at.node, helper.whole); }
      });
    }

    /** How sure it is that these letters stand out: a rank, null, or "mixed" when that differs along the line. */
    function tells(node, at, line, leaf) {
      const lane = at.flow.lane;
      if (!lane) return toldBy(node, at, line, leaf);
      if (shownIn(line, lane, null) !== line) return toldBy(node, at, line, leaf, true);
      // What doesn't clearly show where it is now can do so after a scroll, or stay covered however far that goes.
      const now = toldBy(node, at, line, leaf);
      if (typeof now === "string" || now === SHOWN) return now;
      const later = toldBy(node, at, line, leaf, true);
      return typeof later === "string" || later === null ? later : Math.max(now, Math.min(later, SCROLLED));
    }

    /** The same for where they are now, or with `far` for anywhere a scroll can bring them. */
    function toldBy(node, at, line, leaf, far = false) {
      const looks = at.looks;
      const fill = colourOf(looks.webkitTextFillColor || looks.color);
      // An email made to keep us busy gets "can't be told" for the rest of its words.
      if (!fill || at.drawn || at.first || at.inked.some((one) => one.unknown) || compared > MOST_COMPARED) return DOUBTFUL;
      // Letters painted in a background first, and then in their own colour, which can be see-through.
      const lower = at.inked.reduce((low, { colours }) => colours.flatMap((one) => low.map((other) => onto(one, other))).slice(0, 65), [[0, 0, 0, 0]]);
      if (lower.length > 64) return DOUBTFUL;
      const inks = lower.map((low) => onto(fill, low));
      const under = behind(at, line, at.flow.lane, leaf, far);
      const all = under.mixed ? null : besides(node, at, line, leaf, far);
      if (!all) return "mixed";
      const extra = [...(looks.textShadow === "none" ? [] : coloursIn(looks.textShadow).colours), ...at.thick.map(colourOf),
        ...(parseFloat(looks.webkitTextStrokeWidth) > 0 ? [colourOf(looks.webkitTextStrokeColor)] : [])];
      const apart = (one, colour) => Math.max(...[0, 1, 2].map((i) => Math.abs(one[i] - colour[i]))) * one[3] * at.alpha;
      const alike = !under.unknown && [...inks, ...(at.inked.length ? lower : []), ...extra].every((one) => one && under.colours.every((colour) => apart(one, colour) <= ALIKE));
      const cover = far ? coverOf(at, line, at.flow.lane, all, alike) : "clear";
      if (cover === "hidden" && !at.odd) return null;
      if (alike) {
        const helped = at.odd || (under.bare && darkPage)
          || all.some(({ unknown, border, colour, shades, over }) => (over && cover === "covered") ? false : unknown || border || [colour, ...shades].some((one) => one === null || (one && inks.some((ink) => apart(ink, one) > ALIKE))));
        return helped ? DOUBTFUL : null;
      }
      if (under.unknown || !inks.every((ink) => under.colours.every((colour) => apart(ink, colour) > CLEAR))) return DOUBTFUL;
      // Where nothing lies over them, what could have doesn't matter.
      const others = cover === "clear" ? all.filter(({ over }) => !over) : all;
      if (at.odd || extra.length || !others.every(plain)) return LIKELY;
      // On any mix of these colours the words stand out, when one part of it (red, green or
      // blue) is always lighter or always darker than theirs. Then it doesn't matter where each is.
      const colours = [...under.colours, ...others.flatMap(({ colour, shades }) => [colour, ...shades].filter(Boolean))];
      const clear = inks.every((ink) => [0, 1, 2].some((i) => [1, -1].some((way) => colours.every((colour) => (colour[i] - ink[i]) * way * ink[3] * at.alpha > CLEAR))));
      if (!clear) return under.vague || others.length ? LIKELY : SHOWN;
      const [wide, high] = [line.right - line.left, line.bottom - line.top];
      const along = [0.02, 0.25, 0.5, 0.75, 0.98].map((part) => [line.left + wide * part, line.top + high / 2]);
      return !others.length || allUnder(others, at, line, along) ? SHOWN : LIKELY;
    }

    // ---- the parts of it: words and pictures

    function readable(at) {
      return !at.shut && at.looks.visibility === "visible" && at.alpha >= FAINT && (at.first || parseFloat(at.looks.fontSize) * at.scale >= SMALLEST);
    }

    function boxesOf(node, from, to) { range.setStart(node, from); range.setEnd(node, to); return [...range.getClientRects()]; }

    function upright(at) { return /^(vertical|sideways)/.test(at.looks.writingMode); }

    /** The middle of a line, where its letters are. Lines next to each other can touch, their middles don't. */
    function lineOf(box, at) {
      const [x, y] = upright(at) ? [box.width / 4, 1] : [1, box.height / 4];
      return { left: box.left + Math.min(x, box.width / 4), right: box.right - Math.min(x, box.width / 4),
        top: box.top + Math.min(y, box.height / 4), bottom: box.bottom - Math.min(y, box.height / 4) };
    }

    /** The words of one text from letter `start` on that aren't clearly hidden, in pieces of
     *  one rank each. Afterwards `text.kept` says whether its last letter is in them. */
    function wordsIn(text, start) {
      const { node, at } = text, { data } = node, looks = at.looks;
      const boxes = start ? boxesOf(node, start, data.length) : text.boxes;
      text.kept = false;
      if (!SHOWS.test(data)) return [];
      const tidy = (words) => (/^(pre|break)/.test(looks.whiteSpace) ? words : words.replace(/[ \t\r\n\f]+/g, " "));
      if (at.moving && boxes.length && !at.shut) {
        text.kept = true;
        return [{ words: tidy(data.slice(start)), rank: DOUBTFUL, top: Math.max(0, boxes[0].top) }];
      }
      if (!readable(at)) return [];
      const down = upright(at);
      const long = boxes.reduce((sum, box) => sum + (down ? box.height : box.width), 0);
      // Squashed flat, or all letters on top of each other. An accent takes no room of its own.
      const letters = Array.from(data.slice(start).replace(NO_ROOM, "")).length;
      if (boxes.reduce((sum, box) => Math.max(sum, down ? box.width : box.height), 0) < SMALLEST || long < letters) return [];
      const size = parseFloat(looks.fontSize);
      const crowded = parseFloat(looks.letterSpacing) < -0.15 * size || parseFloat(looks.wordSpacing) < -0.5 * size || size * at.scale < SMALL
        || (boxes.length > 1 && parseFloat(looks.lineHeight) < 0.6 * size) || !["none", "", undefined].includes(looks.webkitTextSecurity);
      const pieces = [];
      let open = null, blank = "";
      divide(start, data.length, boxes);
      text.kept = Boolean(open);
      return pieces.filter(({ words }) => SHOWS.test(words)).map((piece) => ({ ...piece, words: tidy(piece.words) }));

      function add(words, rank, top) {
        if (rank === null) { open = null; blank = " "; return; }
        if (!open || open.rank !== rank) pieces.push(open = { words: blank, rank, top });
        open.words += words;
        blank = "";
      }

      /** Cut in halves until every part is one thing, so a box that shows one line gives one line. */
      function divide(from, to, all) {
        const words = data.slice(from, to);
        // Where the writing turns round, some browsers add boxes without a size.
        const sized = all.filter((box) => box.width > 0 && box.height > 0), parts = sized.length ? sized : all;
        if (!parts.length || !SHOWS.test(words)) {
          const kept = parts.length || !/^\s*$/.test(words) ? words : " ";
          if (open) open.words += kept; else blank += kept;
          return;
        }
        const ranks = parts.map((box) => rankOf(box, false));
        if (typeof ranks[0] !== "string" && ranks.every((rank) => rank === ranks[0])) { add(words, ranks[0], parts[0].top); return; }
        const half = middleOf(from, to, ranks.includes("cut"));
        if (half) { divide(from, half, boxesOf(node, from, half)); divide(half, to, boxesOf(node, half, to)); return; }
        const last = parts.map((box) => rankOf(box, true)), shown = last.filter((rank) => rank !== null);
        add(words, !shown.length ? null : Math.min(...shown, shown.length < last.length ? DOUBTFUL : SHOWN), parts[0].top);
      }

      /** Where to cut: between two words, or in a word when its box cuts it too. Null: nowhere. */
      function middleOf(from, to, inWords) {
        let half = from + Math.ceil((to - from) / 2);
        const [before, after] = [data.slice(from, half).search(/\s\S*$/), data.slice(half, to - 1).search(/\s/)];
        if (after >= 0 && (before < 0 || after < half - from - before)) return half + after + 1;
        if (before >= 0) return from + before + 1;
        if (!inWords && to - from <= 20) return null;
        // Not between a letter and its accents, or in an emoji.
        const inLetter = (nth) => nth < to && /[\p{M}\uDC00-\uDFFF]/u.test(String.fromCodePoint(data.codePointAt(nth)));
        const middle = half;
        while (inLetter(half)) half++;
        if (half === to) for (half = middle; half > from && inLetter(half);) half--;
        return half > from && half < to ? half : null;
      }

      /** The rank of one line, or why it has to be cut: "cut" or "mixed". */
      function rankOf(box, leaf) {
        const { reach, rest } = at.flow;
        const seen = overlap(box, reach);
        const [size, along] = down ? ["width", ["top", "bottom"]] : ["height", ["left", "right"]];
        const high = down ? seen.right - seen.left : seen.bottom - seen.top;
        // Of a line cut off from above or below, less than a third can't be read.
        if (high < box[size] / 3 || seen[along[1]] <= seen[along[0]]) return null;
        const cutOff = seen[along[0]] > box[along[0]] + 1 || seen[along[1]] < box[along[1]] - 1;
        if (cutOff && !leaf) return "cut";
        const middle = (box[along[0]] + box[along[1]]) / 2;
        if (cutOff && (middle < seen[along[0]] || middle > seen[along[1]])) return null;
        const line = lineOf(box, at);
        const resting = holds(rest, line);
        if (!resting && touches(rest, line) && !leaf && (line[along[0]] < rest[along[0]] || line[along[1]] > rest[along[1]])) return "cut";
        const told = tells(node, at, overlap(line, reach), leaf);
        return typeof told === "string" || told === null ? told : Math.min(told, crowded ? LIKELY : resting ? SHOWN : SCROLLED);
      }
    }

    /** The rank of a picture, or null when there is none to see. */
    function pictureRank(node, at, box) {
      const SHAPES = ["rect", "circle", "ellipse", "path", "line", "polyline", "polygon", "text", "image", "use", "foreignObject"];
      const shape = at.drawn && SHAPES.includes(at.name);
      if ((!["img", "video"].includes(at.name) && !shape) || at.alpha < FAINT) return null;
      const unloaded = at.name === "img" && !own.pictureWidth(node) && own.read(node, "src") !== null;
      if (unloaded && box.right >= box.left && box.bottom >= box.top) return DOUBTFUL;
      if (shape && !["image", "use", "foreignObject"].includes(at.name) && looksEmpty(at.looks)) return null;
      const [wide, high] = [box.right - box.left, box.bottom - box.top];
      if (Math.min(wide, high) < 2 || Math.max(wide, high) <= SMALLEST) return null;
      if (!big(box, FINGER) || at.odd || at.moving || at.name === "video") return DOUBTFUL;
      if (shape) {
        const ink = colourOf(at.looks.fill), under = behind(at, box, at.around.lane, true);
        const plain = ["rect", "circle", "ellipse"].includes(at.name) && ink && Number(at.looks.fillOpacity) === 1 && !under.unknown && !under.vague;
        if (!plain || !under.colours.every((colour) => [0, 1, 2].some((i) => Math.abs(ink[i] - colour[i]) * ink[3] * at.alpha > CLEAR))) return DOUBTFUL;
      } else if (at.alpha < 0.3 || !["50% 50%", undefined].includes(at.looks.objectPosition)) return DOUBTFUL;
      const resting = big(overlap(box, at.around.rest), FINGER) ? SHOWN : SCROLLED;
      const cover = underCover(at, box);
      if (cover === "hidden") return null;
      // Under something else for half of it or more, and it may not be seen at all.
      const open = (far) => {
        const others = besides(null, at, box, true, far).filter(({ words, over }) => !words && !(over && cover === "clear"));
        const covers = others.reduce((sum, { box: other }) => { const both = overlap(other, box); return sum + (both.right - both.left) * (both.bottom - both.top); }, 0);
        const spots = [0.1, 0.5, 0.9].flatMap((x) => [0.1, 0.5, 0.9].map((y) => [box.left + wide * x, box.top + high * y]));
        return covers * 2 < wide * high || (others.every(({ over, by }) => by && !over) && allUnder(others, at, box, spots));
      };
      if (open(false)) return resting;
      return at.around.lane && cover === "clear" && open(true) ? SCROLLED : LIKELY;
    }

    function looksEmpty({ fill, stroke }) {
      return [fill, stroke].every((value) => value === "none" || (colourOf(value) || [0, 0, 0, 1])[3] < FAINT);
    }

    function climbs(node, to) {
      for (let one = node; one; one = own.parent(one)) if (one === to) return true;
      return false;
    }

    /** The part of a picture an <area> covers, or null when it is too small to tap. */
    function partOf(area) {
      const shape = (own.read(area, "shape") || "rect").trim().toLowerCase();
      if (shape === "default") return { left: 0, top: 0, right: Infinity, bottom: Infinity };
      const at = (own.read(area, "coords") || "").split(/[\s,;]+/).filter(Boolean).map(Number);
      if (at.length < 3 || at.some(Number.isNaN)) return null;
      const round = /^circ/.test(shape);
      const part = round ? { left: at[0] - at[2], top: at[1] - at[2], right: at[0] + at[2], bottom: at[1] + at[2] }
        : around(at.flatMap((x, nth) => (nth % 2 || nth + 1 >= at.length ? [] : [[x, at[nth + 1]]])));
      return part && big(part, SMALLEST + 1) ? { ...part, odd: /^poly/.test(shape) } : null;
    }
  }

  /** A colour as red, green, blue and how solid it is, or null when we can't read it.
   *  A browser writes the newer kinds its own way, so it has to paint those for us. */
  const known = new Map();
  let paper = null;
  function colourOf(value) {
    if (["", undefined, "transparent"].includes(value)) return [0, 0, 0, 0];
    const plain = /^rgba?\(([\d.]+), ([\d.]+), ([\d.]+)(?:, ([\d.]+))?\)$/.exec(value);
    if (plain) return [plain[1], plain[2], plain[3], plain[4] ?? 1].map(Number);
    if (known.has(value)) return known.get(value);
    paper = paper || Object.assign(document.createElement("canvas"), { width: 1, height: 1 }).getContext("2d", { willReadFrequently: true });
    // What it can't read leaves the colour from before, whichever that was.
    const [one, two] = ["#010203", "#040506"].map((before) => { paper.fillStyle = before; paper.fillStyle = value; return paper.fillStyle; });
    let colour = null;
    if (one === two) {
      paper.clearRect(0, 0, 1, 1);
      paper.fillRect(0, 0, 1, 1);
      const [red, green, blue, alpha] = paper.getImageData(0, 0, 1, 1).data;
      colour = [red, green, blue, alpha / 255];
    }
    if (known.size < 5000) known.set(value, colour);
    return colour;
  }

  function numbersIn(value) { return (String(value || "").match(/-?(\d+\.?\d*|\.\d+)(e-?\d+)?/g) || []).map(Number); }

  function overlap(one, two) {
    return { left: Math.max(one.left, two.left), top: Math.max(one.top, two.top),
      right: Math.min(one.right, two.right), bottom: Math.min(one.bottom, two.bottom) };
  }

  /** What is left of an area inside a box. */
  function meet({ reach, rest, lane }, box) { return { reach: overlap(reach, box), rest: overlap(rest, box), lane }; }

  function grown(box, by) { return { left: box.left - by, top: box.top - by, right: box.right + by, bottom: box.bottom + by }; }

  function big(box, size) { return box.right - box.left >= size && box.bottom - box.top >= size; }

  function holds(box, one) { return one.left >= box.left - 1 && one.right <= box.right + 1 && one.top >= box.top - 1 && one.bottom <= box.bottom + 1; }

  function touches(box, one) { return one.right > box.left && one.left < box.right && one.bottom > box.top && one.top < box.bottom; }

  /** Is a part of this line in a corner that is cut round? */
  function cornered(box, [wide, high], line) {
    const past = (from, to, start, end, size) => Math.max(start + size - from, to - (end - size), 0) / (size || 1);
    return past(line.left, line.right, box.left, box.right, wide) ** 2 + past(line.top, line.bottom, box.top, box.bottom, high) ** 2 > 1.1;
  }

  /** What clearly shows goes first, as much of it as fits. What takes a scroll to see
   *  stands among it when all of that fits, and comes after it when it doesn't. What we
   *  can't be sure about comes last, in the room that is left and never in more than half
   *  of all the room. Of the two kinds of doubt, neither can push out the other. Once
   *  something didn't fit, nothing less sure takes the room it leaves. */
  function share(ofRanks, most, between, first) {
    const after = (list, more, room) => (list.length && more.length ? [...list, ...first([...between, ...more], room - list.length)] : first(list.length ? list : more, room));
    const all = ofRanks(SHOWN, SCROLLED);
    if (all.length > most) {
      const seen = ofRanks(SHOWN);
      return seen.length > most ? first(seen, most) : after(seen, ofRanks(SCROLLED), most);
    }
    const [likely, doubtful] = [ofRanks(LIKELY), ofRanks(DOUBTFUL)];
    const room = Math.max(0, Math.min(Math.floor(most / 2), most - all.length) - 2 * between.length);
    const last = first(doubtful, Math.max(Math.floor(room / 2), room - likely.length));
    return after(all, after(first(likely, room - last.length), last, most), most);
  }

  /** What a cut before letter `at` would go through, as [from, to], or null: a word, a letter
   *  with its accents, or a written-out address. Where words are written without spaces
   *  between them, the browser says where one ends. It doesn't know every word, so where the
   *  `room` ends a short row of such letters stays whole. */
  function unitAt(letters, at, room = false) {
    if (at <= 0 || at >= letters.length) return null;
    const run = (kind) => {
      let [from, to] = [at, at];
      while (from > 0 && kind.test(letters[from - 1])) from--;
      while (to < letters.length && kind.test(letters[to])) to++;
      return from < at && to > at ? [from, to] : null;
    };
    const solid = run(IN_ADDRESS);
    if (solid) {
      const row = letters.slice(...solid).join("");
      // Where it starts is clear with https:// or www. in front. Without, all that is written on to it counts.
      for (const { 0: address, index } of row.matchAll(/(?:https?:\/\/|www\.)(?:(?!https?:\/\/)[^])+|^(?:(?!https?:\/\/|www\.)[^])*?[\p{L}\p{N}]\.[\p{L}\p{N}](?:(?!https?:\/\/|www\.)[^])*/giu)) {
        const from = solid[0] + Array.from(row.slice(0, index)).length, to = from + Array.from(address).length;
        if (from < at && at < to) return [from, to];
      }
    }
    const word = run(IN_WORD);
    if (word) return word;
    const tail = room && run(/[\p{L}\p{M}\p{N}]/u);
    if (tail && at - tail[0] <= LONGEST) return tail;
    if (wordCutter && !/\s/.test(letters[at - 1] + letters[at])) {
      const near = letters.slice(Math.max(0, at - 200), at).join("");
      const { segment, index } = wordCutter.segment(near + letters.slice(at, at + 200).join("")).containing(near.length);
      const before = Array.from(near.slice(index)).length, size = Array.from(segment).length;
      if (index < near.length && size <= LONGEST) return [at - before, at - before + size];
    }
    let [from, to] = [at, at];
    while (from > 0 && sticks(letters, from)) from--;
    while (to < letters.length && sticks(letters, to)) to++;
    return from < at ? [from, to] : null;
  }

  /** Does this letter go with the one before it, as one letter on the screen? */
  function sticks(letters, at) {
    if (/[\p{M}\p{Emoji_Modifier}\u200D\u0E33\u0EB3]/u.test(letters[at]) || letters[at - 1] === "\u200D") return true;
    if (!letterCutter) return false;
    // Far enough back for any letter: there is nothing longer than a few signs, but for a pile of accents.
    const near = letters.slice(Math.max(0, at - 40), at).join("");
    return letterCutter.segment(near + letters.slice(at, at + 9).join("")).containing(near.length).index !== near.length;
  }

  /** The first `most` letters, up to the last word that fits in whole. */
  function wholeWords(letters, most) {
    if (letters.length <= most) return letters;
    let end = most;
    for (let unit = unitAt(letters, end, true); unit; unit = unitAt(letters, end, true)) end = unit[0];
    return letters.slice(0, end);
  }

  /** The same pieces, with every word in one of them. A word we aren't sure about all of is one we aren't sure about. */
  function inWholeWords(pieces) {
    const kept = [];
    pieces.forEach((piece) => {
      const next = { ...piece };
      for (let last = kept[kept.length - 1]; last && next.gap === 0 && last.rank !== next.rank; last = kept[kept.length - 1]) {
        // No address we send is longer than this.
        const [early, late] = [last.words.slice(0, -5000), next.words.slice(5000)];
        const before = Array.from(last.words.slice(-5000)), letters = [...before, ...Array.from(next.words.slice(0, 5000))];
        const unit = unitAt(letters, before.length);
        if (!unit) break;
        const middle = last.rank < next.rank ? unit[1] : unit[0];
        last.words = early + letters.slice(0, middle).join("");
        next.words = letters.slice(middle).join("") + late;
        if (last.rank < next.rank) break;
        next.top = Math.min(next.top, last.top);
        if (last.words) break;
        next.gap = kept.pop().gap;
      }
      if (next.words) kept.push(next);
    });
    return kept.map((piece, index) => ({ ...piece, index }));
  }

  /** The first `most` letters, never half of one: an emoji is two halves in JavaScript, and accents stay on. */
  function cut(text, most) {
    const letters = Array.from(text);
    let end = Math.min(most, letters.length);
    while (end > 0 && end < letters.length && sticks(letters, end)) end--;
    return letters.slice(0, end).join("");
  }

  /** Rows of characters that show nothing become one, or they would take the
   *  place of words. Up to two stay as they are: an emoji can hold that many. */
  function squeeze(text) {
    // Accents piled up on one letter don't take the place of words either.
    const flat = text.replace(PILE, (row) => (row.match(/\p{M}/gu)).slice(0, 4).join(""));
    return flat.replace(new RegExp(`[${BLANK}]{2,}`, "gu"), (row) => {
      if (/\n[^\n]*\n/.test(row)) return "\n\n";
      if (row.includes("\n")) return "\n";
      if (row.includes("\t")) return "\t";
      return /[\s\u115F\u1160\u2800\u3164\uFFA0]/.test(row) ? " " : Array.from(row).slice(0, 2).join("");
    }).trim();
  }

  function webAddress(target) {
    const written = String(target || "").trim();
    let url = null;
    // "//host" has no https: in front, and a browser fills it in.
    for (const base of [undefined, "https://nowhere.invalid/"]) {
      try { url = url || new URL(written, base); } catch { /* not a whole address */ }
    }
    return url && /^https?:$/.test(url.protocol) && url.hostname !== "nowhere.invalid" && url.href.length <= 4096 ? url.href : "";
  }

  // ---- asking CatPhish ----------------------------------------------------

  /** The same request the browser extension makes for an email in Outlook
   *  (buildScanRequest in extension/background/service-worker.js). */
  function requestFor(email) {
    // A name or a subject can't add a second, made-up header.
    const header = (value) => value.trim().replace(/[\r\n]+/g, " ");
    const lines = [];
    if (email.sender) lines.push(`From: ${header(email.sender)}`);
    if (email.replyTo) lines.push(`Reply-To: ${header(email.replyTo)}`);
    if (email.subject) lines.push(`Subject: ${header(cut(email.subject.trim(), MAX_HEADER))}`);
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

  /** The heaviest warning signs. Without any, what our AI saw, or, only when
   *  nothing was found, what the checks that ran have to say. */
  function reasonsIn(reply) {
    const list = (value) => (Array.isArray(value) ? value.filter(Boolean) : []);
    const signs = list(reply.findings).filter((sign) => sign.severity === "bad" || sign.severity === "warn")
      .sort((a, b) => (Number(b.weight) || 0) - (Number(a.weight) || 0));
    const checks = (status) => list(reply.checks).filter((check) => check.status === status).map((check) => [check.name, check.detail]);
    const calm = !signs.length && reply.outcome.key === "nothing_found";
    const review = plain(reply.ai_opinion && reply.ai_opinion.summary);
    // A check that saw nothing is no reason for a warning, so it isn't shown as one.
    if (!signs.length && !calm && review) return { heading: "Why", items: [["AI review", review]] };
    const found = signs.length ? signs.map((sign) => [sign.title, sign.detail]) : checks(calm ? "done" : "hit");
    return { heading: calm ? "What we noticed" : "Why",
      items: found.map(([title, detail]) => [plain(title), plain(detail, 220)]).filter(([title]) => title).slice(0, 3) };
  }

  function stepsIn(reply) {
    const plan = reply.outcome.key === "nothing_found" ? null : reply.action_plan && reply.action_plan.next_steps;
    const steps = (Array.isArray(plan) ? plan : []).map((step) => plain(step)).filter(Boolean);
    return steps.length ? steps : [plain(reply.verification_step)].filter(Boolean);
  }

  function showAnswer({ subject, linksUnread, wordsUnread }, reply) {
    const { label, tone, advice } = reply.outcome;
    const heading = show(plain(label), ["bad", "warn", "ok"].includes(tone) ? tone : "");
    // The website lists every check under its answer. This pane doesn't.
    add(out, "p", plain(String(advice || "").replace(", and they're listed below", "")));
    if (linksUnread) add(out, "p", "We couldn't read this email's links this time, so be careful with them.");
    if (wordsUnread) add(out, "p", "We couldn't read this email's words, so be careful with it.");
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
    add(out, "p", wordsUnread && linksUnread ? "We read this email's sender and subject, not its words, links or attached files. A second opinion, not a guarantee."
      : wordsUnread ? "We read this email's sender, subject and links, not its words or attached files. A second opinion, not a guarantee."
      : `We read the start of this email${linksUnread ? ", not its links or" : " and its links, not"} attached files. A second opinion, not a guarantee.`, "fine");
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

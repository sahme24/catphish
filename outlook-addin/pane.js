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
  const [SHOWN, LIKELY, DOUBTFUL] = [2, 1, 0];      // how sure it is that a person sees something
  const ROW = 64;               // px. The page is searched in rows this high
  const SCREEN = 600;           // px. The height of the frame the email is laid out in
  const PICTURES_MS = 1500;
  const MOST_COMPARED = 2e7;    // about a second's work
  // Stands in for every picture, so its place and size stay and nothing is loaded.
  const PICTURE = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='40'/%3E";
  // Characters that show nothing. Not all of them count as spaces in JavaScript.
  const BLANK = "\\s\\p{Default_Ignorable_Code_Point}\\u2800";
  const SHOWS = new RegExp(`[^${BLANK}]`, "u");
  // These and accents go on or next to another letter and take no room of their own.
  const NO_ROOM = new RegExp(`[${BLANK}\\p{M}]+`, "gu");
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
    const entries = withoutComments(value).replace(/"(?:\\.|[^"\\])*"/g, (name) => `\0${aside.push(name) - 1}\0`).split(/[,;]/).map((entry) => {
      const inBrackets = /^([^]*)<([^<>]*)>/.exec(entry);
      const address = inBrackets ? inBrackets[2] : (/[^\s<>()\0]+@[^\s<>()\0]+/.exec(entry) || [""])[0];
      const name = inBrackets ? inBrackets[1].replace(/\0(\d+)\0/g, (_, at) => aside[at]) : "";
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
    return { text: cut(squeeze(text), MAX_TEXT), links: [], linksUnread: true };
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
      walker: own(Document, "createTreeWalker"), range: own(Document, "createRange"),
      parent: own(Node, "parentElement"), swap: own(Node, "replaceChild"),
      name: own(Element, "localName"), read: own(Element, "getAttribute"), write: own(Element, "setAttribute"),
      clear: own(Element, "removeAttribute"), remove: own(Element, "remove"), box: own(Element, "getBoundingClientRect"),
      boxes: own(Element, "getClientRects"), space: own(Element, "namespaceURI"), style: own(HTMLElement, "style"),
      sheets: own(Document, "styleSheets"), outerWidth: own(HTMLElement, "offsetWidth"), outerHeight: own(HTMLElement, "offsetHeight"),
      borderLeft: own(Element, "clientLeft"), borderTop: own(Element, "clientTop"),
      width: own(Element, "clientWidth"), height: own(Element, "clientHeight"),
      fullWidth: own(Element, "scrollWidth"), fullHeight: own(Element, "scrollHeight"),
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
      // The stand-in pictures come from this file, but a browser still takes a moment.
      await Promise.race([Promise.allSettled(pictures.map((picture) => own.loaded(picture))),
        new Promise((resolve) => setTimeout(resolve, PICTURES_MS))]);
      const seen = seenIn(own, inside, targets, width);
      // It has words, yet none of them shows here. Outlook may show them all the same.
      return worded && !SHOWS.test(seen.text) ? { ...seen, wordsUnread: true } : seen;
    } finally {
      frame.remove();
    }
  }

  /** What shows of the laid out email, line by line and link by link. Each gets a
   *  rank: SHOWN when it clearly shows, null when it is clearly hidden (then it is
   *  left out), and LIKELY or DOUBTFUL when we can't be sure: words on a picture we
   *  don't load, under something else, behind a filter. LIKELY words stand out from
   *  every colour we know of behind them, DOUBTFUL ones don't. */
  function seenIn(own, inside, targets, width) {
    const root = own.root(inside);
    own.box(root);              // Safari only knows where words are once something had it lay the email out
    const rtl = [root, ...own.all(inside, "body")].some((node) => getComputedStyle(node).direction === "rtl");
    const side = (wide) => ({ left: rtl ? width - wide : 0, top: 0, right: rtl ? width : wide, bottom: Infinity });
    // An area is always two boxes: what somebody can scroll to, and what shows before they do.
    const page = { reach: side(WIDEST), rest: side(Math.max(width, WIDE)) };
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
    let compared = 0;
    let painted = null;         // everything that paints, by where it is, once somebody asks

    // First where everything is, then what shows: what lies behind words can come after them.
    const start = { alpha: 1, scale: 1, flat: true, ratio: [1, 1], flow: page, absolute: page, fixed: page, thick: [], layers: null, block: null,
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
    const found = new Map();    // the links that show
    const note = (link, top, rank) => {
      const known = found.get(link) || { top, rank };
      found.set(link, { top: Math.max(0, Math.min(top, known.top)), rank: Math.max(rank, known.rank) });
    };
    const pieces = [];
    gaps.clear();
    texts.forEach((text) => {
      const at = text.at;
      widen(at, text.gap);      // also around words that turn out to be hidden
      wordsIn(text).forEach((piece, nth) => {
        const last = pieces.length ? pieces[pieces.length - 1].at : at;
        const apart = last === at || last.block === at.block ? 0 : last.paragraph || at.paragraph ? 4 : 3;
        const between = nth ? 0 : taken(at);
        pieces.push({ ...piece, at, index: pieces.length, gap: between === 2 && apart === 3 ? 2 : Math.max(between, apart) });
        if (at.link) note(at.link, piece.top, at.looks.pointerEvents === "none" ? Math.min(piece.rank, LIKELY) : piece.rank);
      });
    });
    const mapped = new Map();   // pictures with several links on them
    places.forEach((at, node) => {
      if (at.gone || at.looks.display === "contents" || at.looks.visibility !== "visible") return;
      const box = overlap(own.box(node), at.around.reach);
      const picture = pictureRank(node, at, box);
      // A finger lands on a link whether it can be seen or not.
      const lands = at.looks.pointerEvents !== "none" && (big(box, FINGER) || at.moving);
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
    const read = inOrder(pieces);
    const RANKS = [SHOWN, LIKELY, DOUBTFUL];
    const inRanks = RANKS.map((rank) => told(read.filter((piece) => piece.rank === rank)));
    return {
      text: share(inRanks.map((some, nth) => (nth && some.length ? ["\n", ...some] : some)), MAX_TEXT).join("").trimStart(),
      links: share(RANKS.map((rank) => [...links.keys()].filter((url) => links.get(url) === rank)), MAX_LINKS),
    };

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
        const bare = { ...up, name, looks, link, shut, moving, above, node };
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
      const at = { node, name, looks, paint: null, link, shut, moving, above, ratio, afloat: up.afloat, layers: up.layers,
        around: looks.position === "fixed" ? up.fixed : looks.position === "absolute" ? up.absolute : up.flow,
        alpha: up.alpha * Number(looks.opacity) * seeThrough,
        scale: up.scale * (turned.scale || 1),
        // Its colours or its shape on the screen are not what they say.
        odd: up.odd || turned.odd || Number(looks.zIndex) < 0 || !["none", ""].includes(others) || !["normal", undefined].includes(looks.mixBlendMode)
          || set(looks.maskImage || looks.webkitMaskImage) || set(looks.webkitMaskBoxImageSource),
        askew: up.askew || Boolean(turned.odd),
        // Nothing lifts it out of the order its parts are written in: what comes later is painted on top.
        flat: up.flat && !holds && looks.position === "static" && Number(looks.opacity) === 1 && ["none", undefined].includes(looks.cssFloat)
          && ["0", "", undefined].includes(looks.order) && ["auto", "", undefined].includes(looks.zIndex) && !/auto|scroll|hidden|clip/.test(looks.overflowX + looks.overflowY)
          && ["normal", undefined].includes(looks.mixBlendMode) && looks.isolation !== "isolate" && !set(looks.maskImage || looks.webkitMaskImage) && !set(looks.clipPath),
        inked: up.inked || /text/.test(looks.webkitBackgroundClip || looks.backgroundClip || ""),
        drawn: up.drawn || name === "svg",
        thick: up.thick,        // lines through and under words that are thick enough to cover them, or to stand behind them
        first: up.first || firstParts.some((part) => ["color", "fontSize", "backgroundColor"].some((way) => getComputedStyle(node, part)[way] !== looks[way])),
        block: /^(inline|ruby)/.test(looks.display) ? up.block : node };
      if (!["none", undefined].includes(looks.cssFloat) || ["absolute", "fixed"].includes(looks.position)) at.afloat = node;
      if (/line/.test(looks.textDecorationLine || "") && parseFloat(looks.textDecorationThickness) > 3) at.thick = [...up.thick, looks.textDecorationColor];
      at.paragraph = at.block === node ? name === "p" : up.paragraph;

      const shape = shapeOf(looks, box, ratio, at.askew);
      if (shape.odd) at.odd = true;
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
        // What a box can scroll to shows as long as some of the box does, wherever it lies now.
        const { left, top, right, bottom } = at.flow.reach;
        at.flow.reach = { ...at.flow.reach, ...(cut.wide && right - left > SMALLEST && cut.wide), ...(cut.high && bottom - top > SMALLEST && cut.high) };
        if (holds) at.absolute = at.flow;
        if (holdsFixed) at.fixed = at.flow;
      }
      at.holder = holds ? { box, looks } : up.holder;
      const paint = at.paint = looks.visibility === "visible" ? paintOf(name, looks) : null;
      const round = roundOf(looks, box, ratio);
      if (paint || (round && cut)) {
        // The colour of <body> fills the whole page, unless <html> has one.
        const everywhere = node === root || (name === "body" && !up.layers && up.above === null);
        const boxes = inline ? [...own.boxes(node)] : [box];
        at.layers = { ...paint, shades: paint ? paint.shades : [], below: up.layers, round, inline, block: at.block, whole: box,
          boxes: everywhere ? null : boxes.map((one) => overlap(one, at.around.reach)),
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
      const scrolled = (way, size, full, from, to, back) => {
        if (!/auto|scroll/.test(way) || size <= SMALLEST) return null;
        const more = Math.max(0, full - size);
        return back ? [from - more, to] : [from, to + more];
      };
      const wide = scrolled(looks.overflowX, inner.width, exact ? own.fullWidth(node) * across : WIDEST, rest.left, rest.right,
        looks.direction === "rtl" || /row-reverse/.test(looks.flexDirection) || /-rl$/.test(looks.writingMode));
      const high = scrolled(looks.overflowY, inner.height, exact ? own.fullHeight(node) * along : Infinity, rest.top, rest.bottom, /column-reverse/.test(looks.flexDirection));
      return { rest, wide: wide && { left: wide[0], right: wide[1] }, high: high && { top: high[0], bottom: high[1] } };
    }

    /** What `clip` and `clip-path` leave of an element. `odd`: we can't tell exactly. */
    function shapeOf(looks, box, [across, along], turned) {
      const path = looks.clipPath || looks.webkitClipPath || "none";
      const old = ["absolute", "fixed"].includes(looks.position) && /^rect\((.*)\)$/.exec(looks.clip || "");
      if (path === "none" && !old) return {};
      const nothing = { box: { left: 0, top: 0, right: 0, bottom: 0 } };
      const [, kind, inner, after] = /^([a-z-]+)\((.*)\)\s*([a-z-]*)$/.exec(path) || [];
      // A length, in px on the screen: "10px", "50%" or "calc(50% + 1px)".
      const px = (value, size, by) => {
        const sum = (/^calc\(([^()]*)\)$/.exec(value || "") || [null, value || ""])[1].replace(/([+-]) /g, "$1").trim().split(/\s+/);
        return sum.reduce((all, one) => all + (/^[+-]?[\d.]+(e-?\d+)?(px|%)?$/.test(one) ? parseFloat(one) * (one.endsWith("%") ? size / 100 : by) : NaN), 0);
      };
      const words = (value) => value.match(/[a-z-]*\([^()]*\)|[^\s,]+/g) || [];
      const from = ({ left, top, right, bottom }) => ({ left: box.left + left, top: box.top + top, right: box.left + right, bottom: box.top + bottom });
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
      // Of a turned element, or in one of its other boxes, the shape is somewhere else.
      if (area && (turned || after)) area = null, odd = true;
      area = area && from(area);
      if (old) {
        const [top, right, bottom, left] = old[1].split(/[\s,]+/).map(parseFloat);
        const edge = (value, by, usual) => (Number.isNaN(value) ? usual : value * by);
        const cutBox = from({ left: edge(left, across, -Infinity), top: edge(top, along, -Infinity), right: edge(right, across, Infinity), bottom: edge(bottom, along, Infinity) });
        area = area ? overlap(area, cutBox) : cutBox;
      }
      return { box: area, odd };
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
      const paint = Number(looks.opacity) > 0 ? paintOf("", looks) || (worded ? { unknown: true } : null) : null;
      const px = (way) => parseFloat(looks[way]);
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
      pseudos.push({ at, paint, rest: area.rest, boxes: [overlap(place, area.reach)] });
    }

    // ---- the parts of it: colours

    /** What an element paints behind its content and around it, or null. `unknown`: with colours we can't tell. */
    function paintOf(name, looks) {
      const colour = colourOf(looks.backgroundColor);
      const image = looks.backgroundImage || "none";
      const { colours: shades, rest } = image === "none" ? { colours: [], rest: "" } : coloursIn(image);
      const shadow = looks.boxShadow || "none";
      const sides = ["Left", "Top", "Right", "Bottom"];
      const border = sides.some((way) => parseFloat(looks[`border${way}Width`]) > 0 && (colourOf(looks[`border${way}Color`]) || [0, 0, 0, 1])[3] > 0);
      const framed = !["none", "", undefined].includes(looks.borderImageSource);
      const outline = !["none", "", undefined].includes(looks.outlineStyle) && parseFloat(looks.outlineWidth) > 0;
      const gradients = image === "none" || (shades.length > 0 && shades.length <= 16 && !shades.includes(null)
        && !rest.replace(GRADIENT, ""));
      const unknown = colour === null || !gradients || /inset/.test(shadow) || framed || (outline && parseFloat(looks.outlineOffset) < 0)
        || !["none", "", undefined].includes(looks.backdropFilter)
        || (["button", "input", "select", "textarea", "progress", "meter"].includes(name) && ![undefined, "none"].includes(looks.appearance || looks.webkitAppearance));
      const far = (value) => numbersIn(coloursIn(value).rest).reduce((sum, one) => sum + Math.abs(one), 0);
      const spill = (shadow === "none" ? 0 : far(shadow)) + (outline ? far(`${looks.outlineWidth} ${looks.outlineOffset}`) : 0)
        + (framed ? far(looks.borderImageOutset) * 16 : 0) + (/drop-shadow/.test(looks.filter || "") ? far(looks.filter) * 2 : 0);
      if (!(colour && colour[3] > 0) && !shades.length && !unknown && !border && !spill) return null;
      return { colour: colour && colour[3] > 0 ? colour : null, shades: gradients ? shades : [], unknown, border, spill,
        maybe: Boolean(looks.backgroundClip) && !/(border|padding)-box$/.test(looks.backgroundClip) };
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

    /** Every colour that can be behind a line of words, going down until nothing shines through. */
    function behind(at, line, leaf) {
      const over = [];
      let [unknown, vague, bare] = [false, false, true];
      for (let layer = at.layers; layer && bare; layer = layer.below) {
        compared++;
        let maybe = layer.maybe || (layer.inline && layer.block !== at.block);
        if (layer.boxes) {
          const under = layer.boxes.find((box) => holds(box, line));
          const touched = under || layer.boxes.some((box) => touches(box, line));
          if (!touched) {
            if (layer.spill && layer.boxes.some((box) => touches(grown(box, layer.spill), line))) unknown = true;
            continue;
          }
          if (!under && !leaf) return { mixed: true };
          const [left, top, right, bottom] = layer.sides;
          if (layer.border && !(under && holds({ left: under.left + left, top: under.top + top, right: under.right - right, bottom: under.bottom - bottom }, line))) unknown = true;
          maybe = maybe || !under || Boolean(layer.round && cornered(layer.whole, layer.round, line));
        }
        unknown = unknown || Boolean(layer.unknown);
        vague = vague || maybe || layer.shades.length > 0;
        over.push({ ...layer, maybe });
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

    /** What else paints where a line of words is: everything that isn't around the
     *  words themselves, other words included. It can lie behind them or on top. */
    function besides(node, at, line, leaf) {
      if (!painted) {
        painted = { rows: new Map(), tall: [] };
        const put = (one) => one.boxes.forEach((box) => {
          if (!(box.right > box.left && box.bottom > box.top)) return;
          const item = { ...one, box }, [first, last] = [Math.floor(box.top / ROW), Math.floor(box.bottom / ROW)];
          if (last - first > 40) painted.tall.push(item);
          else for (let row = first; row <= last; row++) painted.rows.get(row)?.push(item) || painted.rows.set(row, [item]);
        });
        const shows = (other) => other.looks.visibility === "visible" && other.alpha >= 0.02;
        places.forEach((other, element) => {
          if (other.gone || other.looks.display === "contents" || !shows(other)) return;
          const shape = other.drawn || ["img", "canvas", "video"].includes(other.name);
          const paint = shape ? { unknown: true, spill: other.drawn ? parseFloat(other.looks.strokeWidth) || 0 : 0 } : other.paint;
          if (!paint) return;
          // A column of a table paints behind cells that aren't inside it.
          let holder = other;
          while (/^table-column/.test(other.looks.display) && holder.above && !/table$/.test(holder.looks.display)) holder = holder.above;
          const boxes = other.looks.display === "inline" ? [...own.boxes(element)] : [own.box(holder.node)];
          put({ other, ...paint, rest: other.around.rest, boxes: boxes.map((box) => overlap(grown(box, (paint.spill || 0) * Math.max(...other.ratio)), other.around.reach)) });
        });
        pseudos.forEach(({ paint, rest, boxes }) => { if (paint) put({ ...paint, unknown: true, rest, boxes: boxes.map((box) => grown(box, paint.spill || 0)) }); });
        texts.forEach(({ node: words, at: other, boxes }) => {
          const colour = colourOf(other.looks.webkitTextFillColor || other.looks.color);
          if (shows(other) && !other.shut && !(colour && colour[3] < 0.02)) put({ words, colour, shades: [], rest: other.flow.rest, plain: plainly(words, other), boxes: boxes.map((box) => overlap(grown(box, -1), other.flow.reach)) });
        });
      }
      const near = new Set(painted.tall);
      const [first, last] = [Math.floor(line.top / ROW), Math.floor(line.bottom / ROW)];
      for (let row = first; row <= Math.min(last, first + 40); row++) (painted.rows.get(row) || []).forEach((one) => near.add(one));
      compared += near.size;
      const others = [...near].filter(({ box, other, words }) => touches(box, line) && words !== node && !(other && other.number <= at.number && at.number <= other.last));
      return !leaf && others.some(({ box }) => !holds(box, line)) ? null : others;
    }

    /** Are these only letters in one colour, painted in the order the email has them? */
    function plainly(words, at) {
      return at.flat && !at.first && !at.thick.length && at.looks.textShadow === "none" && !(parseFloat(at.looks.webkitTextStrokeWidth) > 0)
        && !/line/.test(at.looks.textDecorationLine || "") && !/[\p{Extended_Pictographic}\p{Regional_Indicator}\uFE0F\u20E3]/u.test(words.data);
    }

    /** Can this get in the way of a line of words that shows? Not when a box that
     *  scrolls keeps it out of sight there, and not when it is an earlier text that
     *  lies under the words and has another colour than they have. */
    function disturbs({ box, rest, words, plain, colour }, node, at, line, ink) {
      if (!touches(overlap(box, rest), line)) return false;
      const under = plain && at.flat && Boolean(words.compareDocumentPosition(node) & Node.DOCUMENT_POSITION_FOLLOWING);
      return !(under && colour && colour[3] === 1 && Math.max(...[0, 1, 2].map((i) => Math.abs(ink[i] - colour[i]))) * ink[3] > CLEAR);
    }

    /** How sure it is that these letters stand out: a rank, null, or "mixed" when that differs along the line. */
    function tells(node, at, line, leaf) {
      const looks = at.looks;
      const ink = colourOf(looks.webkitTextFillColor || looks.color);
      // An email made to keep us busy gets "can't be told" for the rest of its words.
      if (!ink || at.drawn || at.inked || at.first || compared > MOST_COMPARED) return DOUBTFUL;
      const under = behind(at, line, leaf);
      const others = under.mixed ? null : besides(node, at, line, leaf);
      if (!others) return "mixed";
      const extra = [...(looks.textShadow === "none" ? [] : coloursIn(looks.textShadow).colours), ...at.thick.map(colourOf),
        ...(parseFloat(looks.webkitTextStrokeWidth) > 0 ? [colourOf(looks.webkitTextStrokeColor)] : [])];
      const apart = (one, colour) => Math.max(...[0, 1, 2].map((i) => Math.abs(one[i] - colour[i]))) * one[3] * at.alpha;
      const alike = !under.unknown && [ink, ...extra].every((one) => one && under.colours.every((colour) => apart(one, colour) <= ALIKE));
      if (alike) {
        const helped = at.odd || (under.bare && darkPage)
          || others.some(({ unknown, border, colour, shades }) => unknown || border || [colour, ...shades].some((one) => one === null || (one && apart(ink, one) > ALIKE)));
        return helped ? DOUBTFUL : null;
      }
      if (under.unknown || !under.colours.every((colour) => apart(ink, colour) > CLEAR)) return DOUBTFUL;
      return under.vague || at.odd || extra.length || others.some((other) => disturbs(other, node, at, line, ink)) ? LIKELY : SHOWN;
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

    /** The words of one text that aren't clearly hidden, in pieces of one rank each. */
    function wordsIn({ node, at, boxes }) {
      const { data } = node, looks = at.looks;
      if (!SHOWS.test(data)) return [];
      const tidy = (words) => (/^(pre|break)/.test(looks.whiteSpace) ? words : words.replace(/[ \t\r\n\f]+/g, " "));
      if (at.moving && boxes.length && !at.shut) return [{ words: tidy(data), rank: DOUBTFUL, top: Math.max(0, boxes[0].top) }];
      if (!readable(at)) return [];
      const down = upright(at);
      const long = boxes.reduce((sum, box) => sum + (down ? box.height : box.width), 0);
      // Squashed flat, or all letters on top of each other. An accent takes no room of its own.
      const letters = Array.from(data.replace(NO_ROOM, "")).length;
      if (boxes.reduce((sum, box) => Math.max(sum, down ? box.width : box.height), 0) < SMALLEST || long < letters) return [];
      const size = parseFloat(looks.fontSize);
      const crowded = parseFloat(looks.letterSpacing) < -0.15 * size || parseFloat(looks.wordSpacing) < -0.5 * size || size * at.scale < SMALL
        || (boxes.length > 1 && parseFloat(looks.lineHeight) < 0.6 * size) || !["none", "", undefined].includes(looks.webkitTextSecurity);
      const pieces = [];
      let open = null, blank = "";
      divide(0, data.length, boxes);
      return pieces.filter(({ words }) => SHOWS.test(words)).map((piece) => ({ ...piece, words: tidy(piece.words) }));

      function add(words, rank, top) {
        if (rank === null) { open = null; blank = " "; return; }
        if (!open || open.rank !== rank) pieces.push(open = { words: blank, rank, top });
        open.words += words;
        blank = "";
      }

      /** Cut in halves until every part is one thing, so a box that shows one line gives one line. */
      function divide(from, to, parts) {
        const words = data.slice(from, to);
        if (!parts.length || !SHOWS.test(words)) {
          const kept = parts.length || !/^\s*$/.test(words) ? words : " ";
          if (open) open.words += kept; else blank += kept;
          return;
        }
        const ranks = parts.map((box) => rankOf(box, false));
        if (typeof ranks[0] !== "string" && ranks.every((rank) => rank === ranks[0])) { add(words, ranks[0], parts[0].top); return; }
        // A word that goes on past what shows before anybody scrolls stays in one piece.
        const half = middleOf(from, to, ranks.includes("cut"), ranks.length === 1 && ranks[0] === "past");
        if (half) { divide(from, half, boxesOf(node, from, half)); divide(half, to, boxesOf(node, half, to)); return; }
        const last = parts.map((box) => rankOf(box, true)), shown = last.filter((rank) => rank !== null);
        add(words, !shown.length ? null : Math.min(...shown, shown.length < last.length ? DOUBTFUL : SHOWN), parts[0].top);
      }

      /** Where to cut: between two words, or in a word when its box cuts it too. Null: nowhere. */
      function middleOf(from, to, inWords, whole) {
        let half = from + Math.ceil((to - from) / 2);
        const [before, after] = [data.slice(from, half).search(/\s\S*$/), data.slice(half, to - 1).search(/\s/)];
        if (after >= 0 && (before < 0 || after < half - from - before)) return half + after + 1;
        if (before >= 0) return from + before + 1;
        if (whole || (!inWords && to - from <= 20)) return null;
        if (/[\uDC00-\uDFFF]/.test(data[half])) half += half + 1 < to ? 1 : -1;
        return half > from && half < to ? half : null;
      }

      /** The rank of one line, or why it has to be cut: "cut", "past" or "mixed". */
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
        if (!resting && touches(rest, line) && !leaf && (line[along[0]] < rest[along[0]] || line[along[1]] > rest[along[1]])) return "past";
        const told = tells(node, at, overlap(line, reach), leaf);
        return typeof told === "string" || told === null ? told : Math.min(told, resting && !crowded ? SHOWN : LIKELY);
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
      if (!big(overlap(box, at.around.rest), FINGER) || at.odd || at.moving || at.name === "video") return DOUBTFUL;
      if (shape) {
        const ink = colourOf(at.looks.fill), under = behind(at, box, true);
        const plain = ["rect", "circle", "ellipse"].includes(at.name) && ink && Number(at.looks.fillOpacity) === 1 && !under.unknown && !under.vague;
        if (!plain || !under.colours.every((colour) => [0, 1, 2].some((i) => Math.abs(ink[i] - colour[i]) * ink[3] * at.alpha > CLEAR))) return DOUBTFUL;
      } else if (at.alpha < 0.3 || !["50% 50%", undefined].includes(at.looks.objectPosition)) return DOUBTFUL;
      // Under something else for half of it or more, and it may not be seen at all.
      const covers = besides(null, at, box, true).filter(({ words }) => !words)
        .reduce((sum, { box: other }) => { const both = overlap(other, box); return sum + (both.right - both.left) * (both.bottom - both.top); }, 0);
      return covers * 2 >= wide * high ? LIKELY : SHOWN;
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
  function meet({ reach, rest }, box) { return { reach: overlap(reach, box), rest: overlap(rest, box) }; }

  function grown(box, by) { return { left: box.left - by, top: box.top - by, right: box.right + by, bottom: box.bottom + by }; }

  function big(box, size) { return box.right - box.left >= size && box.bottom - box.top >= size; }

  function holds(box, one) { return one.left >= box.left - 1 && one.right <= box.right + 1 && one.top >= box.top - 1 && one.bottom <= box.bottom + 1; }

  function touches(box, one) { return one.right > box.left && one.left < box.right && one.bottom > box.top && one.top < box.bottom; }

  /** Is a part of this line in a corner that is cut round? */
  function cornered(box, [wide, high], line) {
    const past = (from, to, start, end, size) => Math.max(start + size - from, to - (end - size), 0) / (size || 1);
    return past(line.left, line.right, box.left, box.right, wide) ** 2 + past(line.top, line.bottom, box.top, box.bottom, high) ** 2 > 1.1;
  }

  /** What clearly shows goes first, as much of it as fits. What we can't be sure
   *  about comes after it, in the room that is left and never in more than half of
   *  all the room. Of the two kinds of doubt, neither can push out the other. */
  function share([shown, likely, doubtful], most) {
    const first = shown.slice(0, most);
    const room = Math.min(Math.floor(most / 2), most - first.length);
    const last = doubtful.slice(0, Math.max(Math.floor(room / 2), room - likely.length));
    return [...first, ...likely.slice(0, room - last.length), ...last];
  }

  /** The first `most` letters, never half of one: an emoji is two halves in JavaScript. */
  function cut(text, most) {
    const letters = Array.from(text);
    return letters.length > most ? letters.slice(0, most).join("") : text;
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
    add(out, "p", wordsUnread ? "We read this email's sender, subject and links, not its words or attached files. A second opinion, not a guarantee."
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

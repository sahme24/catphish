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
  const MAX_HEADER = 512;
  const OUTLOOK_MS = 15000;     // how long Outlook gets to answer
  const HEADERS_MS = 5000;
  const SCAN_MS = 150000;       // longer than our server's own waiting line and time limits
  // What counts as seen, in the email as it is laid out here.
  const WIDEST = 1200;          // px. Nobody scrolls further to the side than this
  const SMALLEST = 5;           // px. Smaller letters can't be read
  const FAINT = 0.1;            // how solid something is, from 0 to 1
  const ALIKE = 24;             // of 255. Two colours this close look like one
  const FINGER = 24;            // px. An empty link this big is still easy to tap
  const SCREEN = 600;           // px. The height of the frame the email is laid out in
  const PICTURES_MS = 1500;
  const MOST_COMPARED = 2e7;    // about a second's work
  // Stands in for every picture, so its place and size stay and nothing is loaded.
  const PICTURE = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='40'/%3E";
  // Characters that show nothing. Not all of them count as spaces in JavaScript.
  const BLANK = "\\s\\p{Default_Ignorable_Code_Point}\\u2800";
  const SHOWS = new RegExp(`[^${BLANK}]`, "u");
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

  /** A Reply-To that is too long, with its names cut and every address kept. */
  function shorter(value) {
    if (Array.from(value).length <= MAX_HEADER) return value;
    // A name in quotes can hold a comma or a made-up address, so it is put aside first.
    const aside = [];
    const entries = value.replace(/"(?:\\.|[^"\\])*"/g, (name) => `\0${aside.push(name) - 1}\0`).split(/[,;]/).map((entry) => {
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
      borderLeft: own(Element, "clientLeft"), borderTop: own(Element, "clientTop"),
      width: own(Element, "clientWidth"), height: own(Element, "clientHeight"),
      fullWidth: own(Element, "scrollWidth"), fullHeight: own(Element, "scrollHeight"),
      loaded: own(HTMLImageElement, "decode"), pictureWidth: own(HTMLImageElement, "naturalWidth"),
    };
  }

  /** The words and links a person sees. The email is laid out in a frame nobody
   *  sees, because its own styles say what is hidden. Its scripts are off there,
   *  and nothing it points to is loaded: what its styles point to is stopped by
   *  this page's Content-Security-Policy, which the frame shares. */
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
    all("*").forEach((node) => ["href", "xlink:href"].forEach((name) => own.clear(node, name)));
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

  /** What shows of the laid out email, piece of text by piece of text and link by
   *  link. Each is seen, hidden (left out), or can't be told: words in the colour
   *  of their background, for example, with a picture we don't load behind them. */
  function seenIn(own, inside, targets, width) {
    const root = own.root(inside);
    own.box(root);              // Safari only knows where words are once something had it lay the email out
    const rtl = [root, ...own.all(inside, "body")].some((node) => getComputedStyle(node).direction === "rtl");
    const page = rtl ? { left: width - WIDEST, top: 0, right: width, bottom: Infinity }
      : { left: 0, top: 0, right: WIDEST, bottom: Infinity };
    const places = new Map();
    const texts = [];
    let compared = 0;
    let painted = null;         // everything with a colour or a picture, once somebody asks

    // First where everything is, then what shows: what lies behind words can come after them.
    const start = { alpha: 1, scale: 1, flow: page, absolute: page, fixed: page, layers: null, block: null };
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
        places.set(node, at);
        if (at.gone) continue;
        if (at.name === "br") widen(at, 3);
        else if (at.block === node && at.afloat !== node) widen(at, at.looks.display === "table-cell" ? 2 : 3);
      }
    }

    const range = own.range(inside);
    const found = new Map();    // the links that show
    const note = (link, top, sure) => {
      const known = found.get(link) || { top, sure };
      found.set(link, { top: Math.min(top, known.top), sure: sure || known.sure });
    };
    const pieces = [];
    gaps.clear();
    texts.forEach(({ node, at, gap }) => {
      widen(at, gap);           // also around words that turn out to be hidden
      const piece = wordsIn(node, at);
      if (!piece.words) return;
      const last = pieces.length ? pieces[pieces.length - 1].at : at;
      const apart = last === at || last.block === at.block ? 0 : last.paragraph || at.paragraph ? 4 : 3;
      const between = taken(at);
      pieces.push({ ...piece, at, index: pieces.length, gap: between === 2 && apart === 3 ? 2 : Math.max(between, apart) });
    });
    pieces.forEach(({ link, top, sure }) => { if (link) note(link, top, sure); });
    const mapped = new Map();   // pictures with several links on them
    places.forEach((at, node) => {
      const box = at.gone || at.looks.display === "contents" || !lit(at) ? null : overlap(own.box(node), at.around);
      if (!box) return;
      const picture = ["img", "svg", "canvas", "video"].includes(at.name);
      const unknown = at.name === "img" && !own.pictureWidth(node) && own.read(node, "src") !== null && box.right >= box.left && box.bottom >= box.top;
      const seen = picture && (unknown || big(box, SMALLEST + 1));
      const uses = own.read(node, "usemap");
      if (seen && uses) mapped.set(uses.replace(/^[^#]*#/, ""), { at, box, unknown });
      if (at.link && (seen || big(box, FINGER))) note(at.link, box.top, seen && !unknown && !at.odd);
    });
    const maps = new Map();     // of two maps with one name, a browser takes the first
    own.all(inside, "map").forEach((map) => { const name = own.read(map, "name"); if (!maps.has(name)) maps.set(name, map); });
    targets.forEach((target, link) => {
      if (own.name(link) !== "area") return;
      const [name] = [...maps].find(([, map]) => climbs(link, map)) || [];
      const under = mapped.get(name);
      const part = under && partOf(link);
      if (part) note(link, under.box.top + (part.top || 0), !under.unknown && !under.at.odd && part.left < under.box.right - under.box.left && part.top < under.box.bottom - under.box.top);
    });

    // An email is read from top to bottom, whatever order its parts are written in.
    const inOrder = (list) => list.map((one) => ({ ...one, screen: Math.floor(one.top / SCREEN) })).sort((a, b) => a.screen - b.screen);
    const links = new Map();
    inOrder([...targets.keys()].filter((link) => found.has(link)).map((link) => ({ link, ...found.get(link) })))
      .forEach(({ link, sure }) => links.set(targets.get(link), sure || Boolean(links.get(targets.get(link)))));
    const told = (list) => Array.from(squeeze(list.map(({ index, gap, words }, at) => (
      GAPS[at && list[at - 1].index !== index - 1 ? Math.max(gap, 3) : gap] + words)).join("")));
    const read = inOrder(pieces);
    const letters = told(read);
    return {
      text: (letters.length <= MAX_TEXT ? letters
        : share(told(read.filter((piece) => piece.sure)), ["\n", ...told(read.filter((piece) => !piece.sure))], MAX_TEXT)).join(""),
      links: links.size <= MAX_LINKS ? [...links.keys()]
        : share([...links.keys()].filter((url) => links.get(url)), [...links.keys()].filter((url) => !links.get(url)), MAX_LINKS),
    };

    // ---- the parts of it

    /** Where an element is, what cuts it off, and what lies behind it. */
    function place(node, up) {
      const name = own.name(node);
      const looks = getComputedStyle(node);
      const link = targets.has(node) ? node : up.link;
      if (up.gone || looks.display === "none" || up.shut === "all" || (up.shut === "details" && name !== "summary")) return { gone: true };
      const shut = looks.contentVisibility === "hidden" ? "all" : name === "details" && own.read(node, "open") === null ? "details" : "";
      // It has no box of its own: only what letters inherit counts.
      if (looks.display === "contents") return { ...up, name, looks, link, shut, above: up };

      const inline = looks.display === "inline";
      const filter = looks.filter || "none";
      const seeThrough = /^opacity\(([\d.]+)\)$/.exec(filter);
      const moved = !inline && looks.transform !== "none";
      const matrix = moved ? new DOMMatrixReadOnly(looks.transform) : null;
      const contained = /paint|strict|content/.test(looks.contain || "");
      const holdsFixed = moved || filter !== "none" || looks.perspective !== "none" || contained;
      const holds = holdsFixed || looks.position !== "static";
      const around = looks.position === "fixed" ? up.fixed : looks.position === "absolute" ? up.absolute : up.flow;
      const at = { name, looks, link, shut, around, flow: around, absolute: holds ? around : up.absolute, fixed: holdsFixed ? around : up.fixed,
        alpha: up.alpha * Number(looks.opacity) * (seeThrough ? Number(seeThrough[1]) : 1),
        scale: up.scale * (matrix ? Math.sqrt(Math.abs(matrix.m11 * matrix.m22 - matrix.m12 * matrix.m21)) : 1),
        odd: up.odd || (filter !== "none" && !seeThrough) || !["normal", undefined].includes(looks.mixBlendMode)
          || !["none", undefined, ""].includes(looks.maskImage || looks.webkitMaskImage),
        inked: up.inked || /text/.test(looks.webkitBackgroundClip || looks.backgroundClip || ""),
        drawn: up.drawn || name === "svg",
        layers: up.layers, above: up,
        block: /^(inline|ruby)/.test(looks.display) ? up.block : node,
        afloat: !["none", undefined].includes(looks.cssFloat) || ["absolute", "fixed"].includes(looks.position) ? node : up.afloat };
      at.paragraph = at.block === node ? name === "p" : up.paragraph;

      const shape = shapeOf(node, looks);
      if (shape.odd) at.odd = true;
      if (shape.box) ["around", "flow", "absolute", "fixed"].forEach((kind) => { at[kind] = overlap(at[kind], shape.box); });
      // What spills out of the whole page can be scrolled to, so the page cuts nothing off.
      const whole = node === root || (name === "body" && getComputedStyle(root).overflowX === "visible");
      if (!inline && !whole) {
        const inner = overlap(at.flow, windowOf(node, looks, contained));
        at.flow = inner;
        if (holds) at.absolute = inner;
        if (holdsFixed) at.fixed = inner;
      }
      const paint = paintOf(looks);
      if (paint) at.layers = { ...paint, box: node === root || name === "body" ? null : own.box(node), below: up.layers };
      return at;
    }

    /** The part of an element its content shows in. */
    function windowOf(node, looks, contained) {
      const cuts = (way) => contained || !["visible", undefined].includes(way);
      const [x, y] = [cuts(looks.overflowX), cuts(looks.overflowY)];
      const open = { left: -Infinity, top: -Infinity, right: Infinity, bottom: Infinity };
      if (!x && !y) return open;
      const box = own.box(node);
      // A box somebody can scroll shows all it holds, unless it is too small to notice.
      const reach = (way, size, full) => (/auto|scroll/.test(way) && size >= 100 ? Math.max(size, full) : size);
      const [left, top] = [box.left + own.borderLeft(node), box.top + own.borderTop(node)];
      return {
        ...open,
        ...(x && { left, right: left + reach(looks.overflowX, Math.min(own.width(node), box.width), own.fullWidth(node)) }),
        ...(y && { top, bottom: top + reach(looks.overflowY, Math.min(own.height(node), box.height), own.fullHeight(node)) }),
      };
    }

    /** What `clip` and `clip-path` leave of an element. */
    function shapeOf(node, looks) {
      const path = looks.clipPath || looks.webkitClipPath || "none";
      const old = ["absolute", "fixed"].includes(looks.position) && /^rect\((.*)\)$/.exec(looks.clip || "");
      if (path === "none" && !old) return {};
      const box = own.box(node);
      if (old) {
        const [top, right, bottom, left] = old[1].split(/[\s,]+/).map(parseFloat);
        const side = (value, usual) => (Number.isNaN(value) ? usual : value);
        const cutBox = { left: box.left + side(left, 0), top: box.top + side(top, 0),
          right: box.left + side(right, Infinity), bottom: box.top + side(bottom, Infinity) };
        if (path === "none") return { box: cutBox };
      }
      const [, kind, inner] = /^([a-z-]+)\((.*)\)/.exec(path) || [];
      const px = (value, size) => (/^-?[\d.]+(px|%)?$/.test(value || "") ? parseFloat(value) * (value.endsWith("%") ? size / 100 : 1) : NaN);
      if (kind === "inset") {
        const [a, b = a, c = a, d = b] = inner.split(" round ")[0].trim().split(/\s+/);
        const sides = [px(d, box.width), px(a, box.height), px(b, box.width), px(c, box.height)];
        if (!sides.some(Number.isNaN)) {
          return { box: { left: box.left + sides[0], top: box.top + sides[1], right: box.right - sides[2], bottom: box.bottom - sides[3] } };
        }
      }
      if (kind === "polygon") {
        const points = inner.replace(/^(nonzero|evenodd),/, "").split(",").map((point) => point.trim().split(/\s+/));
        const xs = points.map(([x]) => px(x, box.width)), ys = points.map(([, y]) => px(y, box.height));
        if (![...xs, ...ys].some(Number.isNaN)) {
          return { odd: true, box: { left: box.left + Math.min(...xs), top: box.top + Math.min(...ys),
            right: box.left + Math.max(...xs), bottom: box.top + Math.max(...ys) } };
        }
      }
      if ((kind === "circle" || kind === "ellipse") && /^0(px|%)?(\s|$)/.test(inner)) return { box: { left: 0, top: 0, right: 0, bottom: 0 } };
      return { odd: true };
    }

    /** The colours an element puts behind its content, or null. */
    function paintOf(looks) {
      const colour = coloursIn(looks.backgroundColor)[0];
      const image = looks.backgroundImage || "none";
      const shades = image === "none" ? [] : coloursIn(image);
      const unknown = /url\(|image-set|cross-fade|element\(/.test(image) || (image !== "none" && !shades.length)
        || (!colour && !/^(transparent)?$/.test(looks.backgroundColor));
      return (colour && colour[3] > 0) || shades.length || unknown ? { colour, shades: shades.slice(0, 8), unknown } : null;
    }

    function coloursIn(value) {
      return [...String(value || "").matchAll(/rgba?\(([\d.]+), ([\d.]+), ([\d.]+)(?:, ([\d.]+))?\)/g)]
        .map(([, red, green, blue, alpha = "1"]) => [red, green, blue, alpha].map(Number));
    }

    /** Every colour that can be behind one point, going down until nothing shines through. */
    function behind(layer, x, y) {
      while (layer && layer.box && !holdsPoint(layer.box, x, y)) layer = layer.below;
      if (!layer) return { colours: [[255, 255, 255]], unknown: false };
      const solid = layer.colour && layer.colour[3] === 1;
      const under = solid ? { colours: [layer.colour], unknown: false } : behind(layer.below, x, y);
      const mixed = (top, low) => [0, 1, 2].map((i) => top[i] * top[3] + low[i] * (1 - top[3]));
      const plainOnes = !solid && layer.colour ? under.colours.map((low) => mixed(layer.colour, low)) : under.colours;
      return { colours: layer.shades.length ? layer.shades.map((shade) => mixed(shade, plainOnes[0])) : plainOnes,
        unknown: under.unknown || layer.unknown };
    }

    function lit(at) { return at.looks.visibility === "visible" && at.alpha >= FAINT; }

    function readable(at) { return !at.shut && lit(at) && parseFloat(at.looks.fontSize) * at.scale >= SMALLEST; }

    /** The words of one text a person can read, with how sure that is. */
    function wordsIn(node, at) {
      const letters = node.data.replace(new RegExp(`[${BLANK}]+`, "gu"), "").length;
      if (!letters || !readable(at)) return {};
      const down = /^(vertical|sideways)/.test(at.looks.writingMode);
      const boxesOf = (from, to) => { range.setStart(node, from); range.setEnd(node, to); return [...range.getClientRects()]; };
      const boxes = boxesOf(0, node.data.length);
      const most = (size) => boxes.reduce((sum, box) => Math.max(sum, size(box)), 0);
      const long = boxes.reduce((sum, box) => sum + (down ? box.height : box.width), 0);
      // Squashed flat, or all letters on top of each other.
      if (most((box) => (down ? box.width : box.height)) < SMALLEST || long < letters) return {};
      const area = at.flow;
      const first = boxes.find((box) => overlapsMiddle(box, area));
      if (!first) return {};
      const x = (Math.max(first.left, area.left) + Math.min(first.right, area.right)) / 2, y = (first.top + first.bottom) / 2;
      const sure = tells(at, x, y);
      if (sure === null) return {};
      const kept = shownOf(0, node.data.length, boxes);
      const words = /^(pre|break)/.test(at.looks.whiteSpace) ? kept : kept.replace(/[ \t\r\n\f]+/g, " ");
      return new RegExp(`[^${BLANK}]`, "u").test(words) ? { words, sure, top: first.top, link: at.link } : {};

      /** Cut in halves until every part is wholly in or out, so a box that shows one line gives one line. */
      function shownOf(from, to, parts = boxesOf(from, to)) {
        const text = node.data.slice(from, to);
        const within = parts.filter((box) => overlapsMiddle(box, area));
        if (!parts.length) return /^\s*$/.test(text) ? " " : text;
        if (!within.length) return " ";
        if (within.length === parts.length && within.every((box) => box.left >= area.left - 1 && box.right <= area.right + 1)) return text;
        if (Array.from(text).length === 1) {
          const middle = (within[0].left + within[0].right) / 2;
          return middle >= area.left && middle <= area.right ? text : "";
        }
        let half = from + Math.ceil((to - from) / 2);
        if (/[\uDC00-\uDFFF]/.test(node.data[half])) half += half + 1 < to ? 1 : -1;
        return shownOf(from, half) + shownOf(half, to);
      }
    }

    /** true: these letters stand out. null: they don't. false: they may. */
    function tells(at, x, y) {
      const looks = at.looks;
      const [ink] = coloursIn(looks.webkitTextFillColor || looks.color);
      if (!ink || at.drawn) return false;
      const under = behind(at.layers, x, y);
      const alike = (colour) => [0, 1, 2].every((i) => Math.abs(ink[i] - colour[i]) * ink[3] * at.alpha <= ALIKE);
      if (!under.colours.every(alike)) return !at.odd;
      const outlined = at.inked || looks.textShadow !== "none" || parseFloat(looks.webkitTextStrokeWidth) > 0;
      return at.odd || under.unknown || outlined || somethingAt(at, x, y, alike) ? false : null;
    }

    /** Is there anything else at this point that these letters could stand out from? */
    function somethingAt(at, x, y, alike) {
      painted = painted || [...places].filter(([, other]) => !other.gone && other.looks.display !== "contents" && lit(other))
        .map(([node, other]) => ({ other, node, paint: ["img", "svg", "canvas", "video"].includes(other.name) ? { unknown: true } : paintOf(other.looks) }))
        .filter(({ paint }) => paint)
        .map(({ other, node, paint }) => ({ other, box: overlap(own.box(node), other.around), unknown: paint.unknown,
          colours: [paint.colour, ...(paint.shades || [])].filter((colour) => colour && colour[3] >= FAINT) }));
      // An email made to keep us busy gets "can't be told" for the rest of its words.
      compared += painted.length;
      if (compared > MOST_COMPARED) return true;
      const mine = new Set();
      for (let one = at; one; one = one.above) mine.add(one);
      return painted.some(({ other, box, unknown, colours }) => holdsPoint(box, x, y) && !mine.has(other)
        && (unknown || !colours.every(alike)));
    }

    function climbs(node, to) {
      for (let one = node; one; one = own.parent(one)) if (one === to) return true;
      return false;
    }

    /** The part of a picture an <area> covers, or null when it is too small to tap. */
    function partOf(area) {
      const shape = (own.read(area, "shape") || "rect").trim().toLowerCase();
      if (shape === "default") return { left: 0, top: 0 };
      const at = (own.read(area, "coords") || "").split(/[\s,;]+/).filter(Boolean).map(Number);
      if (at.length < 3 || at.some(Number.isNaN)) return null;
      if (/^circ/.test(shape)) return at[2] * 2 > SMALLEST ? { left: at[0] - at[2], top: at[1] - at[2] } : null;
      const xs = at.filter((_, i) => i % 2 === 0), ys = at.filter((_, i) => i % 2 === 1);
      const [left, top] = [Math.min(...xs), Math.min(...ys)];
      return Math.max(...xs) - left > SMALLEST && Math.max(...ys) - top > SMALLEST ? { left, top } : null;
    }
  }

  function overlap(one, two) {
    return { left: Math.max(one.left, two.left), top: Math.max(one.top, two.top),
      right: Math.min(one.right, two.right), bottom: Math.min(one.bottom, two.bottom) };
  }

  function big(box, size) { return box.right - box.left >= size && box.bottom - box.top >= size; }

  function holdsPoint(box, x, y) { return x >= box.left && x <= box.right && y >= box.top && y <= box.bottom; }

  /** A line counts as shown when its middle is, and any of it from side to side. */
  function overlapsMiddle(box, area) {
    const middle = (box.top + box.bottom) / 2;
    return middle >= area.top && middle <= area.bottom && box.right > area.left && box.left < area.right;
  }

  /** The first `most` of both. What may be hidden after all gets half of the
   *  room at most, unless the rest is free, and so can't push out what shows. */
  function share(sure, maybe, most) {
    const extra = maybe.slice(0, Math.max(Math.floor(most / 2), most - sure.length));
    const first = sure.slice(0, most - extra.length);
    return [...first, ...extra];
  }

  /** The first `most` letters, never half of one: an emoji is two halves in JavaScript. */
  function cut(text, most) {
    const letters = Array.from(text);
    return letters.length > most ? letters.slice(0, most).join("") : text;
  }

  /** Rows of characters that show nothing become one, or they would take the
   *  place of words. Up to two stay as they are: an emoji can hold that many. */
  function squeeze(text) {
    return text.replace(new RegExp(`[${BLANK}]{2,}`, "gu"), (row) => {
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

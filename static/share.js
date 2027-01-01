/* "Warn someone": after a "Likely scam" or "Be careful" result, a short warning
   to send to family and friends, as words or as a picture.

   Every word of it is written in this file. From the result it reads two keys
   only: which result it is (outcome.key) and which kind of scam it looks like
   (action_plan.scam_type). Each key just picks one of the texts below, and an
   unknown key picks nothing or the general text. So nothing the message says
   can get into the warning: not its words, its sender, its links or any
   name, email or phone number in it. The same holds for the picture, which
   is drawn from the same words, and for the count, which sends one fixed word.

   The words use plain ASCII quotes and dashes, so they fit in a text message. */
const Share = (() => {
  // A fixed tag, the same for everyone, so the owner's stats count how many
  // people a warning brought (threadline/stats.py reads ?ref=).
  const LINK = "https://catphishai.com/scan?ref=warn";
  const SHOWN_LINK = "catphishai.com/scan";
  const CHECK = "Check suspicious texts and emails free, no account needed:";
  const NAME = "catphish-warning.png";

  const RESULTS = {
    likely_scam: { head: "Likely scam", said: "CatPhish AI says it's likely a scam.", ink: "#C9271B" },
    cant_confirm: { head: "Be careful", said: "CatPhish AI found warning signs of a scam.", ink: "#8A5A00" },
  };

  /* One for each kind in threadline/playbooks.py (tests/test_share_warning.py
     checks they match). `kind` goes after the result, `instead` says what to
     do, and `signs` are true of any scam of the kind. */
  const TYPES = {
    bank: {
      kind: "bank or card message",
      instead: "Call the number on the back of your card, or use your bank's app.",
      signs: ["Says your account is locked or a payment is on hold",
              "Asks you to sign in from a link or share a code",
              "Pushes you to act right now"],
    },
    parcel: {
      kind: "parcel or delivery message",
      instead: "Check the courier's own app or site instead.",
      signs: ["Asks for a small fee to deliver a parcel",
              "Has a link that isn't the courier's real site",
              "Says the parcel goes back unless you act fast"],
    },
    tax: {
      kind: "tax or government message",
      instead: "Go to the government's site yourself, not through a link.",
      signs: ["Promises a refund or threatens a fine",
              "Asks for card or bank details",
              "Has a link that isn't the government's real site"],
    },
    invoice: {
      kind: "invoice or payment change",
      instead: "Call the company on a number you know before you pay.",
      signs: ["Asks you to pay now or change bank details",
              "Comes from an address that's slightly off",
              "Says it's urgent or secret"],
    },
    account: {
      kind: "password or account message",
      instead: "Open the app or site yourself to check your account.",
      signs: ["Says your password expires or your account will close",
              "Links to a sign-in page",
              "Asks for a one-time code"],
    },
    job: {
      kind: "job offer",
      instead: "A real job never asks you to pay first.",
      signs: ["Pays a lot for little work",
              "Asks you to pay or buy something first",
              "Moves the chat to another app"],
    },
    family: {
      kind: "family emergency message",
      instead: "Call the person on the number you already have for them.",
      signs: ["Says someone you love is in trouble and needs money",
              "Comes from a new number",
              "Asks you to keep it secret"],
    },
    crypto: {
      kind: "crypto or investment offer",
      instead: "Don't send money or crypto to someone you met online.",
      signs: ["Promises quick or guaranteed profits",
              "Asks you to send crypto or move money",
              "Comes from someone you met online"],
    },
    command: {
      kind: "paste-and-run trick",
      instead: "Never paste or run anything a message or web page tells you to.",
      signs: ["Asks you to paste something into your computer",
              "Says it will fix a problem or prove you're human"],
    },
    generic: {
      kind: "",
      instead: "Check with the person or company another way first.",
      signs: ["Pushes you to act fast",
              "Asks for money, a password or a code",
              "Has a link or number you didn't expect"],
    },
  };

  const pick = (table, key) => typeof key === "string" && Object.hasOwn(table, key) ? table[key] : null;

  /* The warning for a result, or null when there is nothing to warn about. */
  function warning(c) {
    const result = pick(RESULTS, c && c.outcome && c.outcome.key);
    if (!result) return null;
    const type = pick(TYPES, c.action_plan && c.action_plan.scam_type) || TYPES.generic;
    const head = type.kind ? `${result.head}: ${type.kind}` : result.head;
    const story = `${type.kind ? "I got one of these." : "I got a message."} ${result.said} If you get one, don't tap its links or reply. ${type.instead}`;
    const text = [head, "", story, "", "Signs to watch for:", ...type.signs.map(sign => `- ${sign}`), "", CHECK, LINK].join("\n");
    return { result, type, head, story, text };
  }

  /* One fixed word to our own server: no cookies, nothing about the person or
     the message. app.py refuses anything but these words. */
  const STEPS = ["shown", "shared", "copied", "picture"];
  function count(step) {
    if (!STEPS.includes(step)) return;
    try {
      fetch("/api/warn/count", {
        method: "POST", credentials: "omit", keepalive: true, cache: "no-store",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ step }),
      }).catch(() => {});
    } catch { /* counting never gets in the way */ }
  }

  // The picture.

  const face = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || "sans-serif";
  const font = (weight, size, name = "--font-body") => `${weight} ${size}px ${face(name)}`;

  /* Words in lines no wider than `width`. A word too long for a line is cut. */
  function wrap(pen, words, width) {
    const rows = [];
    let row = "";
    for (const word of words.split(" ")) {
      const next = row ? `${row} ${word}` : word;
      if (pen.measureText(next).width <= width) { row = next; continue; }
      if (row) rows.push(row);
      row = word;
      while (pen.measureText(row).width > width && row.length > 1) {
        let n = row.length - 1;
        while (n > 1 && pen.measureText(row.slice(0, n)).width > width) n--;
        rows.push(row.slice(0, n));
        row = row.slice(n);
      }
    }
    if (row) rows.push(row);
    return rows;
  }

  const WIDE = 1080, TALL = 1350, EDGE = 72, FOOT = 150;

  function draw(words, cat) {
    const canvas = document.createElement("canvas"), pen = canvas.getContext("2d");
    canvas.width = WIDE;
    canvas.height = TALL;
    pen.fillStyle = "#FFFFFF";
    pen.fillRect(0, 0, WIDE, TALL);
    const width = WIDE - 2 * EDGE, room = TALL - FOOT - 60;
    const kind = words.type.kind ? words.type.kind[0].toUpperCase() + words.type.kind.slice(1) : "";
    const tell = `If you get a message like this, don't tap its links or reply. ${words.type.instead}`;

    // The largest letters at which everything fits above the foot.
    let size = 52, plan;
    for (;; size -= 2) {
      const big = Math.round(size * 2.1), mid = Math.round(size * 1.3);
      pen.font = font(800, big, "--font-display");
      const head = wrap(pen, words.result.head + ".", width);
      pen.font = font(700, mid);
      const sort = kind ? wrap(pen, kind, width) : [];
      pen.font = font(500, size);
      const body = wrap(pen, tell, width);
      pen.font = font(500, size);
      const signs = words.type.signs.map(sign => wrap(pen, sign, width - 56));
      const lead = size * 1.36;
      const tall = 96 + head.length * big * 1.1 + (sort.length ? 18 + sort.length * mid * 1.25 : 0) + 44
        + body.length * lead + 56 + lead + 14 + signs.reduce((sum, rows) => sum + rows.length * lead + 14, 0);
      plan = { big, mid, head, sort, body, signs, lead };
      if (tall <= room || size <= 26) break;
    }
    const { big, mid, head, sort, body, signs, lead } = plan;
    let y = 96;
    pen.fillStyle = words.result.ink;
    pen.font = font(800, big, "--font-display");
    head.forEach(row => { y += big * 1.1; pen.fillText(row, EDGE, y - big * 0.2); });
    pen.fillStyle = "#0F0F0F";
    if (sort.length) {
      y += 18;
      pen.font = font(700, mid);
      sort.forEach(row => { y += mid * 1.25; pen.fillText(row, EDGE, y - mid * 0.25); });
    }
    y += 44;
    pen.font = font(500, size);
    pen.fillStyle = "#2A2A2A";
    body.forEach(row => { y += lead; pen.fillText(row, EDGE, y - lead * 0.28); });
    y += 56;
    pen.fillStyle = "#0F0F0F";
    pen.font = font(700, size);
    y += lead;
    pen.fillText("Signs to watch for", EDGE, y - lead * 0.28);
    y += 14;
    pen.font = font(500, size);
    signs.forEach(rows => {
      pen.beginPath();
      pen.arc(EDGE + 14, y + lead * 0.5, 9, 0, 7);
      pen.fillStyle = words.result.ink;
      pen.fill();
      pen.fillStyle = "#2A2A2A";
      rows.forEach(row => { y += lead; pen.fillText(row, EDGE + 56, y - lead * 0.28); });
      y += 14;
    });

    pen.fillStyle = "#0A0A0A";
    pen.fillRect(0, TALL - FOOT, WIDE, FOOT);
    let left = EDGE;
    if (cat) {
      pen.drawImage(cat, EDGE - 6, TALL - FOOT + (FOOT - 92) / 2, 92, 92);
      left = EDGE + 112;
    }
    pen.fillStyle = "#FFFFFF";
    pen.font = font(700, 38);
    pen.fillText("Check texts and emails free,", left, TALL - FOOT / 2 - 8, WIDE - left - EDGE);
    pen.font = font(500, 38);
    pen.fillStyle = "#FF8B2B";
    pen.fillText(`no account needed: ${SHOWN_LINK}`, left, TALL - FOOT / 2 + 40, WIDE - left - EDGE);
    return canvas;
  }

  async function picture(words) {
    const cat = new Image();
    cat.src = "/static/favicon.svg";
    const drawn = await Promise.all([
      cat.decode().then(() => cat, () => null),
      ...["800 109px Gabarito", "500 52px Figtree", "700 52px Figtree"].map(one => document.fonts.load(one).catch(() => {})),
    ]);
    const canvas = draw(words, drawn[0]);
    const blob = await new Promise(done => canvas.toBlob(done, "image/png"));
    if (!blob) throw new Error("no picture");
    return { canvas, blob, file: new File([blob], NAME, { type: "image/png" }) };
  }

  // The panel.

  const $ = id => document.getElementById(id);
  let now = null, made = null, turn = 0;
  const counted = new Set();         // the results whose panel was counted as shown, on this page only

  const shares = data => {
    try { return !!(navigator.share && (!navigator.canShare || navigator.canShare(data))); } catch { return false; }
  };
  const sharesFiles = file => {
    try { return !!(navigator.share && navigator.canShare && navigator.canShare({ files: [file] })); } catch { return false; }
  };
  const say = words => { $("shareStatus").textContent = words; };
  const closed = why => !!why && (why.name === "AbortError" || why.name === "InvalidStateError");

  /* Every step below runs for one result (`mine`, the turn it began on) and
     holds its own words and picture. When a newer result came in while it
     waited, it stops without touching the clipboard, a download or the page. */

  async function copy(text, mine) {
    try {
      await navigator.clipboard.writeText(text);
      if (mine !== turn) return;
      say("Copied. Paste it into a text or an email.");
      count("copied");
    } catch {
      if (mine !== turn) return;
      // Without the clipboard, the words stand open and chosen, ready to copy by hand.
      $("shareSee").open = true;
      const range = document.createRange();
      range.selectNodeContents($("shareWords"));
      const chosen = getSelection();
      chosen.removeAllRanges();
      chosen.addRange(range);
      say("Copying didn't work here. The words are selected above: copy them from there.");
    }
  }

  async function send() {
    say("");
    const mine = turn, words = now;
    if (!words) return;
    const data = { title: words.head, text: words.text };
    if (!shares(data)) { await copy(words.text, mine); return; }
    try {
      await navigator.share(data);
      count("shared");
      if (mine === turn) say("Thanks for warning them.");
    } catch (why) {
      // Closing the Share menu is no mistake, and neither is a second tap while
      // it opens. Anything else: the words, to copy.
      if (mine === turn && !closed(why)) await copy(words.text, mine);
    }
  }

  /* A phone opens its Share menu only right after the tap, so where it could
     share the picture it is drawn beforehand. */
  function prepare(mine) {
    picture(now).then(done => { if (mine === turn) made = { turn: mine, ...done }; }, () => {});
  }

  async function keep() {
    say("");
    const mine = turn, words = now, button = $("sharePicture");
    if (!words) return;
    let ready = made && made.turn === mine ? made : null;
    if (!ready) {
      button.disabled = true;
      try {
        ready = { turn: mine, ...(await picture(words)) };
      } catch {
        if (mine === turn) say("The picture didn't work here. Send the words instead.");
        return;
      } finally {
        button.disabled = false;
      }
      if (mine !== turn) return;
      made = ready;
    }
    const { file, blob } = ready;
    if (!sharesFiles(file)) { save(blob); return; }
    try {
      await navigator.share({ files: [file], text: words.text });
      count("picture");
      if (mine === turn) say("Thanks for warning them.");
    } catch (why) {
      if (mine === turn && !closed(why)) save(blob);
    }
  }

  function save(blob) {
    const link = document.createElement("a"), url = URL.createObjectURL(blob);
    link.href = url;
    link.download = NAME;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    say("Saved. Attach it to a text or an email.");
    count("picture");
  }

  /* Shows the panel for this result, or hides it. Runs after every change of
     result, so it always follows what the page says above it. */
  function offer(c) {
    const panel = $("sharePanel");
    if (!panel) return;
    const words = warning(c);
    turn += 1;
    made = null;
    now = words;
    panel.classList.toggle("hidden", !words);
    if (!words) return;
    say("");
    $("shareWords").textContent = words.text;
    $("shareSend").textContent = shares({ title: words.head, text: words.text }) ? "Send a warning" : "Copy the warning";
    $("sharePicture").textContent = navigator.share && navigator.canShare ? "Share as a picture" : "Save as a picture";
    $("shareSend").onclick = send;
    $("sharePicture").onclick = keep;
    if (navigator.share && navigator.canShare) prepare(turn);
    const seen = `${c.case_id || ""}|${c.outcome.key}`;
    if (!counted.has(seen)) {
      counted.add(seen);
      count("shown");
    }
  }

  return { offer, warning, TYPES, RESULTS, LINK };
})();

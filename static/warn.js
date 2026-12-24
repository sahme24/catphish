/* "Warn your family": one picture of the fake page with its circles, for the
   phone's own Share menu. It is drawn on this device, and it goes nowhere until
   the person sends it. Nothing from their message is on it. */
const Warn = (() => {
  const WIDE = 1080, TALL = 1350, EDGE = 56, FOOT = 134;
  const RED = "#E5261A", INK = "#0F0F0F", NAME = "scam-warning.jpg";
  const SAYS = "I got this message today. If you get it too, don’t open the link.";
  const CAT = [
    "M11.6 11.4 Q14.4 11.4 16.6 12.6 C20.4 15.2 22.8 18.8 25.0 21.8 Q32 23.2 39.0 21.8 C41.2 18.8 43.6 15.2 47.4 12.6 Q49.6 11.4 52.4 11.4",
    "M17.8 7.8 Q17.0 10.2 16.6 12.6 C15.2 18.2 15.4 23.8 17.4 28.4 C21.2 29.4 24.8 30.8 26.2 33.4 C26.6 35.8 26.6 39.2 26.6 42.4",
    "M46.2 7.8 Q47.0 10.2 47.4 12.6 C48.8 18.2 48.6 23.8 46.6 28.4 C42.8 29.4 39.2 30.8 37.8 33.4 C37.4 35.8 37.4 39.2 37.4 42.4",
    "M17.4 28.4 C14.6 32.0 12.6 35.6 12.8 39.4 C13.0 42.8 16.2 44.6 19.2 46.4 C21.6 47.8 23.6 50.6 26.6 50.2 C28.8 49.9 30.5 48.4 32.0 46.8 C34.2 44.6 36.2 43.4 37.4 42.4",
    "M46.6 28.4 C49.4 32.0 51.4 35.6 51.2 39.4 C51.0 42.8 47.8 44.6 44.8 46.4 C42.4 47.8 40.4 50.6 37.4 50.2 C35.2 49.9 33.5 48.4 32.0 46.8 C29.8 44.6 27.8 43.4 26.6 42.4",
    "M26.6 42.2 Q32 40.8 37.4 42.2", "M25.0 50.4 C26.8 54.8 29.2 56.2 32.0 56.2 C34.8 56.2 37.2 54.8 39.0 50.4"];
  const SHARE = '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 15V3M7.5 7.5 12 3l4.5 4.5M6 11H4.5v9.5h15V11H18"/></svg>';

  const face = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || "sans-serif";
  const font = (weight, size, name = "--font-body") => `${weight} ${size}px ${face(name)}`;

  function rounded(pen, x, y, w, h, r) {
    pen.beginPath();
    pen.moveTo(x + r, y);
    pen.arcTo(x + w, y, x + w, y + h, r);
    pen.arcTo(x + w, y + h, x, y + h, r);
    pen.arcTo(x, y + h, x, y, r);
    pen.arcTo(x, y, x + w, y, r);
    pen.closePath();
  }
  function number(pen, n, x, y, r) {      // x, y: the middle
    pen.beginPath();
    pen.arc(x, y, r + 5, 0, 7);
    pen.fillStyle = "#FFFFFF";
    pen.fill();
    pen.beginPath();
    pen.arc(x, y, r, 0, 7);
    pen.fillStyle = RED;
    pen.fill();
    pen.fillStyle = "#FFFFFF";
    pen.font = font(800, Math.round(r * 1.15));
    pen.textAlign = "center";
    pen.fillText(String(n), x, y + r * 0.41);
    pen.textAlign = "left";
  }
  function ring(pen, x, y, w, h, r, thin) {
    for (const [colour, thick] of thin ? [["#FFFFFF", 12], [RED, 7]] : [["#FFFFFF", 18], [RED, 9]]) {
      rounded(pen, x, y, w, h, r);
      pen.strokeStyle = colour;
      pen.lineWidth = thick;
      pen.stroke();
    }
  }

  /* A sentence in lines, with one piece of it in bold. A web address too long
     for a line goes on in the next one, after a dot or a hyphen if it can. */
  function lines(pen, { text, strong }, size, width) {
    const at = strong ? text.indexOf(strong) : -1, rows = [[]];
    const wide = (words, bold) => { pen.font = font(bold ? 700 : 500, size); return pen.measureText(words).width; };
    let x = 0, i = 0;
    const put = parts => { for (const part of parts) { rows[rows.length - 1].push({ ...part, x }); x += part.wide; } };
    const cut = (word, from) => {
      const parts = [];
      for (let k = 0; k < word.length; k++) {
        const bold = at >= 0 && from + k >= at && from + k < at + strong.length, last = parts[parts.length - 1];
        if (last && last.bold === bold) last.words += word[k];
        else parts.push({ words: word[k], bold });
      }
      for (const part of parts) part.wide = wide(part.words, part.bold);
      return parts;
    };
    for (const word of text.split(" ")) {
      let rest = word, from = i, gap = x ? wide(" ", false) : 0;
      for (;;) {
        const parts = cut(rest, from), long = parts.reduce((sum, part) => sum + part.wide, 0);
        if (x + gap + long <= width) { x += gap; put(parts); break; }
        if (x) { rows.push([]); x = gap = 0; continue; }
        let n = rest.length - 1;
        while (n > 1 && cut(rest.slice(0, n), from).reduce((sum, part) => sum + part.wide, 0) > width) n--;
        const nice = Math.max(rest.lastIndexOf("-", n - 1), rest.lastIndexOf(".", n - 1)) + 1;
        if (nice > 3) n = nice;
        put(cut(rest.slice(0, n), from));
        rows.push([]);
        x = 0;
        rest = rest.slice(n);
        from += n;
      }
      i += word.length + 1;
    }
    return rows;
  }
  function write(pen, rows, x, y, size) {
    pen.fillStyle = INK;
    rows.forEach((row, i) => row.forEach(({ words, bold, x: at }) => {
      pen.font = font(bold ? 700 : 500, size);
      pen.fillText(words, x + at, y + size * 0.98 + i * size * 1.34);
    }));
  }

  /* The address in its bar: as large as it fits, and always with its end, which
     says whose site it is. */
  function address(pen, { address: host, site }, x, middle, width) {
    const whole = host.endsWith(site);
    let first = whole ? host.slice(0, -site.length) : "", last = whole ? site : host, size = 46;
    const long = () => {
      pen.font = font(500, size);
      const one = pen.measureText(first).width;
      pen.font = font(700, size);
      return [one, one + pen.measureText(last).width];
    };
    while (long()[1] > width && size > 30) size -= 2;
    while (long()[1] > width && first.length > 1) first = "…" + first.replace(/^…/, "").slice(1);
    while (long()[1] > width) last = "…" + last.replace(/^…/, "").slice(1);
    const [one] = long();
    pen.font = font(500, size);
    pen.fillStyle = "#5F5F5F";
    pen.fillText(first, x, middle + size * 0.34);
    pen.font = font(700, size);
    pen.fillStyle = INK;
    pen.fillText(last, x + one, middle + size * 0.34);
  }

  /* The part of the page with its boxes, x, y, w and h saying where it goes. A
     phone's page keeps its width, a computer's is drawn larger. */
  function page(pen, img, marks, x, y, w, h) {
    const boxes = marks.filter(mark => mark.box).map(mark => mark.box), shape = img.naturalHeight / img.naturalWidth;
    const left = Math.min(...boxes.map(b => b[0]), 1), right = Math.max(...boxes.map(b => b[0] + b[2]), 0);
    const part = shape >= 1 || !boxes.length ? 1 : Math.min(1, Math.max(0.52, (right - left) * 1.3));
    const across = w / part, tall = across * shape;
    const aside = Math.min(across - w, Math.max(0, (left + right) / 2 * across - w / 2));
    const top = Math.min(...boxes.map(b => b[1])) * tall, low = Math.max(...boxes.map(b => b[1] + b[3])) * tall + 44;
    // From the top of the page when all its boxes are there, or else from above the first box.
    const down = !boxes.length || low <= h ? 0 : Math.max(0, Math.min(tall - h, low - h, top - 90));
    pen.save();
    pen.beginPath();
    pen.rect(x, y, w, h);
    pen.clip();
    pen.drawImage(img, x - aside, y - down, across, tall);
    marks.forEach(({ box }, i) => {
      if (!box) return;
      // On the edge of the box itself: right above it stands what it asks for.
      const at = [x - aside + box[0] * across, y - down + box[1] * tall, box[2] * across, box[3] * tall];
      ring(pen, ...at, 9, true);
      number(pen, i + 1, Math.min(x + w - 32, at[0] + at[2]), at[1] + at[3] / 2, 26);
    });
    pen.restore();
    return tall - down;
  }

  function draw(img, trick) {
    const canvas = document.createElement("canvas"), pen = canvas.getContext("2d");
    canvas.width = WIDE;
    canvas.height = TALL;
    pen.fillStyle = "#FFFFFF";
    pen.fillRect(0, 0, WIDE, TALL);
    pen.fillStyle = "#D3231A";
    pen.font = font(800, 92, "--font-display");
    pen.fillText("Don’t tap this link.", EDGE, 126);
    pen.fillText("It’s likely a scam.", EDGE, 218);

    // The browser window: the address, and the page under it.
    const phone = img.naturalHeight >= img.naturalWidth, x = EDGE, y = 264, w = WIDE - 2 * EDGE, bar = 158;
    const end = TALL - FOOT - 48, marks = trick.marks, few = marks.length < 3;
    const side = phone ? 446 : w;                                        // how wide the page is drawn
    let size = few ? 42 : 38, dot = few ? 32 : 27, room, said, tall;
    const gap = few ? 38 : 26;
    // The sentences beside a phone's page, or under a computer's. Smaller letters when there are many words.
    for (;; size -= 2) {
      const width = phone ? w - side - 78 : w - 2 * dot - 22;
      said = marks.map(mark => lines(pen, mark, size, width));
      tall = said.map(rows => rows.length * size * 1.34 + (phone ? 2 * dot + 14 : 0));
      room = tall.reduce((sum, one) => sum + one, 0) + gap * (marks.length - 1);
      if (room <= (phone ? end - y - bar - 66 : 330) || size <= 24) break;
    }
    const bottom = phone ? end : end - room - 34, frame = [x, y, w, bottom - y, 26];
    pen.save();
    rounded(pen, ...frame);
    pen.clip();
    pen.fillStyle = "#E4E4E4";
    pen.fillRect(x, y, w, bar);
    page(pen, img, marks, x, y + bar, side, bottom - y - bar);
    if (phone) {
      pen.fillStyle = "#D6D6D6";
      pen.fillRect(x + side, y + bar, 2, bottom - y - bar);
    }
    pen.restore();
    rounded(pen, ...frame);
    pen.strokeStyle = "#BDBDBD";
    pen.lineWidth = 3;
    pen.stroke();
    rounded(pen, x + 22, y + 22, w - 44, bar - 44, 20);
    pen.fillStyle = "#FFFFFF";
    pen.fill();
    address(pen, trick, x + 52, y + bar / 2, w - 44 - 60 - 40);
    marks.forEach((mark, i) => {
      if (mark.box) return;
      ring(pen, x + 14, y + 14, w - 28, bar - 28, 26);
      number(pen, i + 1, x + w - 24, y + 32, 32);
    });

    let at = phone ? y + bar + 34 : bottom + 34;
    marks.forEach((mark, i) => {
      if (phone) {
        number(pen, i + 1, x + side + 40 + dot, at + dot, dot);
        write(pen, said[i], x + side + 40, at + 2 * dot + 14, size);
      } else {
        number(pen, i + 1, x + dot, at + size * 0.67, dot);
        write(pen, said[i], x + 2 * dot + 22, at, size);
      }
      at += tall[i] + gap;
    });

    pen.fillStyle = "#0A0A0A";
    pen.fillRect(0, TALL - FOOT, WIDE, FOOT);
    rounded(pen, EDGE, TALL - FOOT + 27, 80, 80, 18);
    pen.fillStyle = "#E4882B";
    pen.fill();
    pen.save();
    pen.translate(EDGE + 8, TALL - FOOT + 35);
    pen.strokeStyle = "#FFFFFF";
    pen.lineWidth = 3.4;
    pen.lineCap = pen.lineJoin = "round";
    CAT.forEach(path => pen.stroke(new Path2D(path)));
    pen.restore();
    pen.fillStyle = "#FFFFFF";
    pen.font = font(600, 41);
    pen.fillText("Strange message? Check it free: catphishai.com", EDGE + 106, TALL - FOOT / 2 + 14, WIDE - 2 * EDGE - 106);
    return canvas;
  }

  async function make(picture, trick) {
    const img = new Image();
    img.src = picture;
    // Without these the words would be drawn in another font.
    await Promise.all([img.decode(), ...["800 92px Gabarito", "500 42px Figtree", "700 42px Figtree", "800 32px Figtree", "600 41px Figtree"]
      .map(one => document.fonts.load(one).catch(() => {}))]);
    const canvas = draw(img, trick);
    const blob = await new Promise(done => canvas.toBlob(done, "image/jpeg", 0.92));
    if (!blob) throw new Error("no picture");
    return { canvas, blob, file: new File([blob], NAME, { type: "image/jpeg" }) };
  }

  const el = (tag, cls, text) => {
    const made = document.createElement(tag);
    if (cls) made.className = cls;
    if (text) made.textContent = text;
    return made;
  };

  /* Puts the button into `host`. The picture is made before anybody taps, because
     a phone only opens its Share menu right after the tap. */
  function offer(host, { picture, trick }) {
    const button = el("button", "btn primary lg warn-button"), note = el("p", "warn-note", "Makes a picture of the fake page to send. Nothing from your message is on it.");
    const status = el("p", "warn-status"), here = el("div", "warn-here");
    button.type = "button";
    button.innerHTML = SHARE;
    button.append("Warn your family");
    status.setAttribute("role", "status");
    host.replaceChildren(button, note, here, status);
    const gone = () => { if (button.parentNode === host) host.replaceChildren(); };
    let made = null;
    const ready = make(picture, trick).then(one => (made = one));
    ready.catch(gone);

    const canShare = one => {
      try { return !!(navigator.share && navigator.canShare && navigator.canShare({ files: [one.file] })); } catch { return false; }
    };
    async function save() {
      const link = el("a"), url = URL.createObjectURL(made.blob);
      link.href = url;
      link.download = NAME;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      status.textContent = "Saved. Attach it to a message to your family.";
    }
    async function copy() {
      try {
        const png = new Promise(done => made.canvas.toBlob(done, "image/png"));
        await navigator.clipboard.write([new ClipboardItem({ "image/png": png })]);
        status.textContent = "Copied. Paste it into a message to your family.";
      } catch { status.textContent = "That didn’t work here. Save the picture instead."; }
    }
    /* Where there is no Share menu: the picture itself, to copy or save. */
    function show() {
      const img = el("img"), row = el("div", "warn-row"), keep = el("button", "btn", "Save the picture");
      img.src = made.canvas.toDataURL("image/jpeg", 0.92);
      img.alt = "The warning: don’t tap this link, it’s likely a scam. The fake page with its circles, and what each one means.";
      keep.type = "button";
      keep.onclick = save;
      if (navigator.clipboard && navigator.clipboard.write && window.ClipboardItem) {
        const take = el("button", "btn primary", "Copy the picture");
        take.type = "button";
        take.onclick = copy;
        row.append(take);
      }
      row.append(keep);
      here.replaceChildren(img, row);
      button.hidden = true;
      (row.firstChild).focus();
    }
    button.onclick = async () => {
      status.textContent = "";
      try { if (!made) await ready; } catch { return; }
      if (!canShare(made)) { show(); return; }
      try {
        await navigator.share({ files: [made.file], text: SAYS });
      } catch (why) {
        // Closing the menu is no mistake. Anything else: hand over the picture itself.
        if (!why || why.name !== "AbortError") show();
      }
    };
    return ready;
  }
  return { offer };
})();

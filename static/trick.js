/* "What's behind the link": shows the page a scam link opens, with the fake
   address and the box that asks for something secret circled, and one sentence
   for each circle. Then the cat's paw plays it once: it taps the link, the page
   opens, and you see where your card number would have gone.

   Nothing here touches the real page. It is a picture our server took, and what
   the paw "types" is only drawn on it. */
const Trick = (() => {
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)");
  const RED_RING = '<svg aria-hidden="true"><rect class="tk-edge" pathLength="1"/><rect class="tk-line" pathLength="1"/></svg>';
  // An outstretched arm, drawn from above. Its tip is at 48, 20.
  const PAW = `<svg viewBox="0 0 96 480" aria-hidden="true">
    <path d="M27 480V86C13 79 7 64 10 49c2-13 13-19 23-15C37 20 59 20 63 34c10-4 21 2 23 15 3 15-3 30-17 37v394z" fill="#FF8B2B" stroke="#0A0A0A" stroke-width="3.5" stroke-linejoin="round"/>
    <path d="M33 34c-2 6-2 12 0 18M63 34c2 6 2 12 0 18" fill="none" stroke="#0A0A0A" stroke-width="3.5" stroke-linecap="round"/>
    <path d="M27 128h16M27 158h22M27 188h16M69 143H53M69 173H47M69 203H53" fill="none" stroke="#C25E0C" stroke-width="5" stroke-linecap="round"/></svg>`;
  // Clearly made up. The page never gets any of it.
  const TYPED = {
    card: "1234 5678 9012 3456", cvv: "123", code: "123 456", pin: "••••", password: "••••••••••",
    sin: "123 456 789", ssn: "123 45 6789", bank: "0012 3456 789", phrase: "apple river ocean …",
  };

  const make = (tag, cls, text) => {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text) el.textContent = text;
    return el;
  };
  function ring(number) {
    const el = make("span", "tk-ring");
    el.setAttribute("aria-hidden", "true");
    el.innerHTML = RED_RING;
    el.append(make("i", "tk-no", String(number)));
    return el;
  }
  /* The host with the part that says whose site it is in bold. */
  function address(trick) {
    const el = make("span", "tk-address"), site = trick.site;
    const whole = trick.address.endsWith(site);
    el.append(whole ? trick.address.slice(0, -site.length) : "", make("b", "", whole ? site : trick.address));
    return el;
  }

  /* A sentence with one piece of it in bold. */
  function words({ text, strong }) {
    const el = make("span"), at = strong ? text.indexOf(strong) : -1;
    if (at < 0) el.textContent = text;
    else el.append(text.slice(0, at), make("b", "", strong), text.slice(at + strong.length));
    return el;
  }

  /* The end of what stood in front of the link, from the start of a sentence
     when one starts there. */
  function ending(text) {
    if (text.length <= 170) return text;
    const end = text.slice(-170), stop = end.search(/[.!?\n]\s+\S/);
    return "…" + (stop >= 0 && stop < 110 ? end.slice(stop + 1) : end.replace(/^\S*/, "")).trimStart();
  }

  /* `picture` is a data address and `trick` comes from the server (trick.py).
     `link` is what the message showed for the link, and `before` what it said
     right in front of it. `broken` is called when the picture can't be shown. */
  function show(host, { picture, trick, before = "", link: shown = "The link in this message", broken = () => {} }) {
    const stage = make("div", "tk-stage"), bar = make("div", "tk-bar"), view = make("div", "tk-view");
    const pic = make("div", "tk-pic"), img = make("img"), list = make("ol", "tk-list");
    img.alt = "The page behind the link";
    bar.append(address(trick));
    const steps = trick.marks.map((mark, i) => {
      const el = ring(i + 1), item = make("li");
      if (mark.box) {
        // On the edge of the box itself: right above it stands what it asks for.
        const [left, top, width, height] = mark.box.map(n => n * 100);
        el.style.cssText = `left:calc(${left}% - 1px);top:calc(${top}% - 1px);width:calc(${width}% + 2px);height:calc(${height}% + 2px)`;
        pic.append(el);
      } else bar.append(el);
      item.append(make("i", "tk-no", String(i + 1)), words(mark));
      item.firstChild.setAttribute("aria-hidden", "true");
      list.append(item);
      return { mark, ring: el, item };
    });
    pic.prepend(img);
    view.append(pic);
    stage.append(bar, view);
    const seen = make("div", "tk-seen"), said = make("div", "tk-said"), again = make("button", "tk-again", "Play it again");
    again.type = "button";
    seen.append(stage, again);
    said.append(list, make("p", "tk-note", "This is the page we saw. What gets typed is only drawn on our picture."));
    host.replaceChildren(make("p", "tk-lead", "We opened it for you, so you don’t have to."), seen, said);

    const boxes = steps.filter(s => s.mark.box);
    let rest = 0;      // how far up the picture is moved so its last circle can be seen
    /* A phone page fills the width. A computer page is drawn larger, around its
       boxes, because at this size nobody could read it. */
    function fit() {
      const shape = img.naturalHeight / img.naturalWidth, phone = img.naturalWidth < 1200;
      host.classList.toggle("tk-phone", phone);
      const width = view.clientWidth;
      if (!width || !shape) return;
      const first = boxes[0] && boxes[0].mark.box;
      const left = Math.min(...boxes.map(({ mark: { box } }) => box[0])), right = Math.max(...boxes.map(({ mark: { box } }) => box[0] + box[2]));
      const part = phone || !first ? 1 : Math.min(1, Math.max((right - left) * 1.3, width / 960));
      const shown = width / part, tall = shown * shape;
      const aside = part < 1 ? Math.min(shown - width, Math.max(0, (left + right) / 2 * shown - width / 2)) : 0;
      const last = boxes.length ? Math.min(tall, Math.max(...boxes.map(({ mark: { box } }) => (box[1] + box[3]) * tall)) + 64) : tall;
      // The picture never slides past what stands above the first box.
      const top = first ? Math.max(0, first[1] * tall - 48) : 0;
      // Low enough that the sentence under it is on the same screen, with some
      // of the page left under the last box, where the paw comes in.
      const beside = list.offsetLeft > stage.offsetLeft;
      const under = again.offsetHeight + (beside ? 0 : Math.max(...steps.map(s => s.item.offsetHeight)));
      const room = Math.max(280, Math.min(beside ? 760 : 600, window.innerHeight - bar.offsetHeight - under - 70));
      const height = Math.min(tall, Math.max(260, last - top, Math.min(last, room)));
      rest = Math.max(0, last - height);
      // Each number stands half beside its box, where the page has no words.
      for (const { mark: { box }, ring } of boxes) {
        const margin = (1 - box[0] - box[2]) * shown;
        ring.style.setProperty("--out", Math.max(-14, Math.min(18, margin - 3)) + "px");
      }
      pic.style.width = shown + "px";
      pic.style.marginLeft = -aside + "px";
      view.style.height = height + "px";
      move(rest);
    }
    const move = up => {
      pic.style.transform = `translateY(${-up}px)`;
      bar.classList.toggle("over", up > 0);
    };
    img.onload = () => { fit(); watch(); };
    img.onerror = broken;
    img.src = picture;
    let wide = 0;      // fit() changes the height itself, so only the width counts
    if ("ResizeObserver" in window) new ResizeObserver(() => {
      if (view.clientWidth === wide) return;
      wide = view.clientWidth;
      if (playing) stop();
      requestAnimationFrame(fit);
    }).observe(view);

    let turn = 0, playing = false, start, paw;
    const wait = async (ms, mine) => {
      await new Promise(go => setTimeout(go, ms));
      if (mine !== turn) throw wait;
    };
    const place = (x, y) => { paw.style.transform = `translate(${x}px, ${y}px)`; };
    function stop() {
      turn++;
      playing = false;
      again.textContent = "Play it again";
      stage.classList.remove("playing");
      host.classList.remove("tk-playing");
      stage.querySelectorAll(".tk-typed, .tk-start, .tk-paw").forEach(el => el.remove());
      steps.forEach(s => { s.ring.classList.remove("drawn"); s.item.classList.remove("now"); });
      pic.classList.remove("gliding");
      move(rest);
    }
    async function press(x, y, mine) {
      place(x, y);
      await wait(860, mine);
      paw.classList.add("down");
      await wait(180, mine);
      paw.classList.remove("down");
    }
    const aside = () => place(stage.clientWidth * 0.86, stage.clientHeight + 60);
    async function point(step, mine) {
      steps.forEach(s => s.item.classList.toggle("now", s === step));
      step.ring.classList.add("drawn");
      await wait(Math.max(1900, step.mark.text.length * 38), mine);   // time to read it
    }
    /* The colour right behind the words in a box, so typing covers the hint. */
    function paper(box) {
      try {
        const c = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
        c.canvas.width = c.canvas.height = 1;
        c.drawImage(img, (box[0] + box[2] * 0.95) * img.naturalWidth, (box[1] + box[3] / 2) * img.naturalHeight, 1, 1, 0, 0, 1, 1);
        const [r, g, b] = c.getImageData(0, 0, 1, 1).data;
        return { back: `rgb(${r},${g},${b})`, ink: r + g + b > 330 ? "#0F0F0F" : "#FFFFFF" };
      } catch { return { back: "#FFFFFF", ink: "#0F0F0F" }; }
    }
    async function type(step, mine) {
      const { box, on } = step.mark, field = make("span", "tk-typed"), look = paper(box);
      field.setAttribute("aria-hidden", "true");
      const [left, top, width, height] = box.map(n => n * 100), tall = box[3] * pic.clientHeight;
      field.style.cssText = `left:calc(${left}% + 3px);top:calc(${top}% + 3px);width:calc(${width}% - 6px);height:calc(${height}% - 6px);`
        + `background:${look.back};color:${look.ink};font-size:${Math.max(11, Math.min(20, tall * 0.46))}px`;
      pic.append(field);
      for (const letter of TYPED[on] || "") {
        field.textContent += letter;
        await wait(letter === " " ? 90 : 60, mine);
      }
      await wait(350, mine);
    }

    async function play() {
      if (playing || calm.matches) return;
      stop();
      const mine = turn;
      playing = true;
      again.textContent = "Stop";
      stage.classList.add("playing");
      host.classList.add("tk-playing");
      start = make("div", "tk-start");
      const bubble = make("p"), link = make("b", "", shown);
      bubble.append(ending(before.trim()), link);
      start.append(bubble);
      paw = make("div", "tk-paw");
      paw.innerHTML = PAW;
      paw.setAttribute("aria-hidden", "true");
      start.setAttribute("aria-hidden", "true");
      stage.append(start, paw);
      move(0);
      paw.style.transition = "none";
      aside();
      paw.getBoundingClientRect();
      paw.style.transition = "";
      try {
        await wait(700, mine);
        const at = link.getBoundingClientRect(), box = stage.getBoundingClientRect();
        await press(at.right - box.left - 28, at.top - box.top + at.height * 0.55, mine);
        start.classList.add("tapped");
        await wait(180, mine);
        aside();
        start.classList.add("open");
        await wait(1000, mine);
        for (const step of steps) {
          if (!step.mark.box) { await point(step, mine); continue; }
          if (step === boxes[0] && rest) {
            pic.classList.add("gliding");
            move(rest);
            await wait(1000, mine);
            pic.classList.remove("gliding");
          }
          const at = step.ring.getBoundingClientRect(), now = stage.getBoundingClientRect();
          // At the empty end of the box, so the paw never lies on what gets typed.
          await press(at.right - now.left - Math.min(30, at.width * 0.12), at.top - now.top + at.height * 0.6, mine);
          aside();
          await type(step, mine);
          await point(step, mine);
        }
        stop();
      } catch (why) { if (why !== wait) { stop(); throw why; } }
    }
    again.onclick = () => { if (playing) stop(); else play(); };
    /* Once by itself, when it is really on screen. Scrolling away ends it. */
    function watch() {
      if (!("IntersectionObserver" in window)) return;
      let played = false;
      new IntersectionObserver(seen => {
        const now = seen[seen.length - 1];
        const much = Math.max(now.intersectionRatio, now.intersectionRect.height / (now.rootBounds ? now.rootBounds.height : Infinity));
        if (much >= 0.6 && !played) { played = true; play(); }
        if (!now.isIntersecting && playing) stop();
      }, { threshold: [0, 0.2, 0.4, 0.6, 0.8] }).observe(stage);
    }
    return { play, stop, again };
  }
  return { show };
})();

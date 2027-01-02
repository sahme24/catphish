/* "Try it here" on the front page, for computers: a small inbox to click
   through, with the cat's answer next to the open email. index.html loads this
   file and try-it-here.css when somebody scrolls, then calls tryItHere(). The
   emails and answers are written here: nothing is scanned and nothing leaves
   the page. */
function tryItHere() {
  const $ = id => document.getElementById(id);
  /* The mark in the current colour, for the badge and the answer. */
  const LYNX = `<svg class="lynx" viewBox="8 4 48 56" aria-hidden="true"><path d="M11.6 11.4Q14.4 11.4 16.6 12.6C20.4 15.2 22.8 18.8 25 21.8Q32 23.2 39 21.8C41.2 18.8 43.6 15.2 47.4 12.6Q49.6 11.4 52.4 11.4M17.8 7.8Q17 10.2 16.6 12.6C15.2 18.2 15.4 23.8 17.4 28.4C21.2 29.4 24.8 30.8 26.2 33.4C26.6 35.8 26.6 39.2 26.6 42.4M46.2 7.8Q47 10.2 47.4 12.6C48.8 18.2 48.6 23.8 46.6 28.4C42.8 29.4 39.2 30.8 37.8 33.4C37.4 35.8 37.4 39.2 37.4 42.4M17.4 28.4C14.6 32 12.6 35.6 12.8 39.4C13 42.8 16.2 44.6 19.2 46.4C21.6 47.8 23.6 50.6 26.6 50.2C28.8 49.9 30.5 48.4 32 46.8C34.2 44.6 36.2 43.4 37.4 42.4M46.6 28.4C49.4 32 51.4 35.6 51.2 39.4C51 42.8 47.8 44.6 44.8 46.4C42.4 47.8 40.4 50.6 37.4 50.2C35.2 49.9 33.5 48.4 32 46.8C29.8 44.6 27.8 43.4 26.6 42.4M26.6 42.2Q32 40.8 37.4 42.2M25 50.4C26.8 54.8 29.2 56.2 32 56.2C34.8 56.2 37.2 54.8 39 50.4"/></svg>`;
  $("demoMail").innerHTML = `
    <ul class="inbox" id="demoList" aria-label="Example inbox"></ul>
    <div class="reader">
      <div class="words">
        <button type="button" class="back" id="demoBack"><svg viewBox="0 0 20 20" aria-hidden="true"><path d="M12 4l-6 6 6 6"/></svg>Inbox</button>
        <div class="message" id="demoMessage"></div>
      </div>
      <div class="result-card" id="demoCard" role="status" hidden>
        <div class="top">${LYNX}CatPhish<button type="button" id="demoClose" aria-label="Close the answer">&times;</button></div>
        <p class="answer"></p>
        <p class="do"></p>
        <ol class="steps" hidden></ol>
        <figure class="shot" hidden>
          <div class="shot-window" role="img">
            <div class="shot-bar" aria-hidden="true"><i></i><i></i><i></i><span class="shot-url"></span></div>
            <div class="shot-page" aria-hidden="true"></div>
          </div>
          <figcaption><b>What the AI agent saw:</b> <span></span></figcaption>
        </figure>
        <ul></ul>
      </div>
      <button type="button" class="cat-badge" id="demoCat">${LYNX}<span></span></button>
    </div>`;

  const MARK = { x: ["Warning", "M3.5 3.5l9 9M12.5 3.5l-9 9"], y: ["OK", "M2.5 8.5l3.5 3.5 7.5-8"] };
  const make = (tag, text, cls) => {
    const el = document.createElement(tag);
    if (text) el.textContent = text;
    if (cls) el.className = cls;
    return el;
  };
  function mark(kind) {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg"), path = document.createElementNS(NS, "path");
    svg.setAttribute("class", kind);
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", MARK[kind][0]);
    path.setAttribute("d", MARK[kind][1]);
    svg.append(path);
    return svg;
  }

  /* The cat's arm, seen from above. The spot it taps with is at 48, 30. The
     drawing has the proportions of its box in the CSS, or it would sit elsewhere. */
  const CAT_PAW = `<svg viewBox="0 0 96 2585">
    <path d="M27 2590V86C13 79 7 64 10 49c2-13 13-19 23-15C37 20 59 20 63 34c10-4 21 2 23 15 3 15-3 30-17 37v2504z" fill="#FF8C2B" stroke="#0F0F0F" stroke-width="3.5" stroke-linejoin="round"/>
    <path d="M33 34c-2 6-2 12 0 18M63 34c2 6 2 12 0 18" fill="none" stroke="#0F0F0F" stroke-width="3.5" stroke-linecap="round"/>
    <path d="M37 126V2585M59 141V2585" fill="none" stroke="#C25E0C" stroke-width="16" stroke-dasharray="5 25"/></svg>`;

  /* It plays by itself while it is on screen: the cat's paw reaches for the
     next step and taps it. The visitor's first real move, touch or key ends
     that, and a round pulse then marks the next step until their first answer.
     `play(hand)` is the script, `next()` the button that comes next, and
     `look(x, y)` turns the cat's eyes. */
  function guideOf(stage, { beside = () => false, play, next, stopped, look = () => {} }) {
    const STOP = Symbol("stopped");
    const ghost = make("span", "", "ghost");
    ghost.setAttribute("aria-hidden", "true");
    ghost.innerHTML = CAT_PAW;
    stage.append(ghost);
    let turn = 0, playing = false, onScreen = false, theirs = false, finished = false, again;

    function pulse() {
      stage.querySelectorAll(".next-step").forEach(el => el.classList.remove("next-step"));
      const step = !playing && !finished && next();
      if (step) step.classList.add("next-step");
    }
    function moveTo(x, y) {
      ghost.style.transform = `translate(${x}px, ${y}px)`;
      const box = stage.getBoundingClientRect();
      look(box.left + x, box.top + y);
    }
    // Back along its own arm until the paw is out of sight. `now`: without the
    // way there, to reach in from that side next.
    function pullBack({ x, y, lean }, now) {
      ghost.style.transitionDuration = now ? "0s" : "0.35s";
      moveTo(lean ? lean < 0 ? stage.clientWidth + 40 : -40 : x, lean ? y : stage.clientHeight + 40);
      ghost.getBoundingClientRect();
      ghost.style.transitionDuration = "";
    }
    // The spots to tap, best ones first, and where the arm comes from: `lean` is
    // -90 for the right, 90 for the left and 0 for below. A row is tapped under
    // its time, in its lower corner, or in the gap beside it, a button beside its
    // words.
    function* spots(el) {
      const r = el.getBoundingClientRect(), time = el.querySelector("time");
      if (time) {
        const t = time.getBoundingClientRect();
        if (beside()) yield [r.right + 6, r.top + r.height / 2, 0];
        for (const x of [t.left - 38, r.right - 34]) for (let y = t.bottom + 10; y < r.bottom - 10; y += 2) yield [x, y, -90];
        return;
      }
      const all = document.createRange();
      all.selectNodeContents(el);
      const words = all.getBoundingClientRect(), y = r.top + r.height / 2, end = 11;
      yield [Math.max(words.right + 14, r.right - end), y, -90];
      yield [Math.min(words.left - 14, r.left + end), y, 90];
      for (let x = r.right - end; x > r.left; x -= 8) yield [x, r.bottom - 8, 0];
    }
    // The first of them where the paw and its arm lie on no words, in the
    // coordinates of the stage. With very large text there may be none.
    function reach(el) {
      const words = [], texts = document.createTreeWalker(stage, NodeFilter.SHOW_TEXT);
      while (texts.nextNode()) {
        const text = texts.currentNode, line = document.createRange(), shown = text.parentElement.getBoundingClientRect(), style = getComputedStyle(text.parentElement);
        if (!text.data.trim() || style.visibility === "hidden") continue;
        line.selectNodeContents(text);
        // Words that are cut off have a box as well.
        for (const { left, top, right, bottom } of line.getClientRects())
          if (top < shown.bottom - 4) words.push({ left, top, bottom, right: Math.min(right, shown.right - parseFloat(style.paddingRight)) });
      }
      const box = stage.getBoundingClientRect();
      for (const [x, y, lean] of spots(el)) {
        const under = words.some(w => {
          // How far it is along the arm, and across it. The paw comes the whole
          // way, so all of it has to be as wide as the paw.
          const far = lean ? lean < 0 ? w.right - x : x - w.left : w.bottom - y;
          const [one, other] = lean ? [w.top - y, w.bottom - y] : [w.left - x, w.right - x];
          return far > -8 && one < 24 && other > -24;
        });
        if (!under) return { x: x - box.left, y: y - box.top, lean };
      }
    }
    async function start() {
      clearTimeout(again);
      if (playing || theirs || !onScreen || reduceMotion) return;
      const mine = ++turn;
      playing = true;
      stage.classList.add("playing");
      pulse();
      const wait = async ms => {
        await new Promise(go => setTimeout(go, ms));
        if (mine !== turn) throw STOP;
      };
      // A slow computer can be behind the clock, so ask the paw itself.
      const arrived = () => Promise.all(ghost.getAnimations().map(move => move.finished)).catch(() => {});
      const hand = {
        wait,
        async press(el) {
          const spot = reach(el);
          ghost.classList.toggle("on", !!spot);
          if (spot) {
            ghost.style.setProperty("--lean", spot.lean + "deg");
            pullBack(spot, true);
            moveTo(spot.x, spot.y);
          }
          await wait(800);
          await arrived();
          await wait(0);
          el.classList.add("near");
          ghost.classList.add("down");
          await wait(450).finally(() => { el.classList.remove("near"); ghost.classList.remove("down"); });
          // It is gone before anything changes, so it never lies on new words.
          if (spot) { pullBack(spot); await arrived(); }
          await wait(spot ? 0 : 360);
        },
      };
      try {
        await wait(400);
        for (let round = 0; round < 2; round++) await play(hand);
        stop();
      } catch (why) { if (why !== STOP) throw why; }
    }
    function stop() {
      clearTimeout(again);
      if (!playing) return;
      turn++;
      playing = false;
      stage.classList.remove("playing");
      ghost.classList.remove("on", "down");
      stopped();
      pulse();
    }
    const takeOver = () => { theirs = true; stop(); };
    // A finger that lands here only to scroll pauses it. A tap ends it, and so
    // does a click that comes without a pointer, from voice control for example.
    stage.addEventListener("pointerdown", stop, true);
    stage.addEventListener("click", takeOver, true);
    stage.addEventListener("focusin", takeOver);
    // A page that scrolls under a resting mouse isn't somebody moving it.
    stage.addEventListener("pointermove", e => {
      if (e.pointerType !== "mouse" || !e.movementX && !e.movementY) return;
      stop();
      look(e.clientX, e.clientY);
    });
    stage.addEventListener("pointerleave", () => { clearTimeout(again); again = setTimeout(start, 1200); });
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(es => {
        const seen = es[es.length - 1].intersectionRatio;
        if (seen >= 0.35 && !onScreen) { onScreen = true; start(); }
        if (seen < 0.1 && onScreen) { onScreen = false; stop(); }
      }, { threshold: [0, 0.1, 0.35] }).observe(stage);
    }
    return { pulse, finish() { finished = true; pulse(); } };
  }

  /* Rows are [mark, check, what it found], with x for a warning and y for
     fine. `visit` is the page its link opens, drawn in PAGES below.
     tests/test_drawn_answers.py runs these emails through the scanner. */
  const MAIL = [
    { from: "Parcel Desk", address: "notice@parcel-desk.example", time: "10:32", subject: "Your parcel is on hold",
      body: ["We tried to deliver your parcel today. Pay the $1.99 redelivery fee in the next 24 hours or it goes back to the sender."],
      button: "Pay $1.99", tone: "bad", answer: "Likely scam",
      advice: "Don't click or reply. Open the company's site yourself to check.",
      visit: { url: "parcel-desk.example/pay", page: "parcel",
        what: "A page asking for your card number, expiry date and security code",
        saw: "A payment form on a website made 3 days ago. It wants your full card details." },
      rows: [["x", "Sender", "The address doesn't match the company it names."],
        ["x", "Wording", "Rushes you and asks for a small payment."]] },
    { from: "Maya Chen", address: "maya@fernhillstudio.example", time: "9:47", subject: "Notes from today's meeting",
      body: ["Here are the notes from this morning. We moved the launch to the second week of January, and Leo is updating the plan.", "Tell me if I missed anything."],
      tone: "ok", answer: "Nothing found",
      advice: "No warning signs. That's not a guarantee, so check another way if something feels off.",
      rows: [["y", "Sender", "The mail records confirm the sender's domain."],
        ["y", "Wording", "No pressure and no requests for private details."],
        ["y", "Links", "None in this message."]] },
    { from: "TD Bank", address: "alerts@td-b4nk.example", time: "8:15", subject: "Your account is locked",
      body: ["We noticed a sign-in from a new device and locked your account. Confirm your password within 12 hours or it will be closed."],
      button: "Confirm password", tone: "bad", answer: "Likely scam",
      advice: "Don't click or sign in. Call the number on the back of your card.",
      visit: { url: "td-b4nk.example/verify", page: "bank",
        what: "A bank sign-in page asking for a card number and password",
        saw: "A fake bank sign-in that asks for your card number and password. The address has a 4 for the a." },
      rows: [["x", "Sender", "The mail records don't back this address."],
        ["x", "Wording", "Asks for your password and sets a deadline."]] },
    { from: "Dana Wells", address: "dana.wells.office@mailbox.example", time: "7:58", subject: "Quick favour",
      body: ["Are you at your desk? I'm in a meeting and can't talk.", "Please pick up four $100 gift cards for a client today and send me the codes. I'll pay you back."],
      tone: "bad", answer: "Likely scam",
      advice: "Don't reply or buy anything. Call Dana on a number you already have.",
      rows: [["x", "Sender", "Replies go to a different address."],
        ["x", "AI review", "Wants gift card codes, and says a call is not possible."],
        ["y", "Links", "None in this message."]] },
    { from: "Quillbrook Books", address: "orders@quillbrookbooks.example", time: "Mon", subject: "Your order has shipped",
      body: ["The Winter Garden is on its way and should arrive on Thursday.", "You don't need to do anything. Your order is in your account on our site."],
      tone: "ok", answer: "Nothing found",
      advice: "No warning signs. That's not a guarantee, so check another way if something feels off.",
      rows: [["y", "Sender", "The mail records confirm the sender's domain."],
        ["y", "Wording", "No pressure and no requests for private details."],
        ["y", "Links", "None in this message."]] },
  ];
  /* The pages the AI agent "opens" for the two emails with a link: drawn here,
     never fetched. The real extension shows a screenshot from a separate browser. */
  const PAGES = {
    bank: `<div class="shot-site bank"><div class="shot-head"><b>TD Bank</b><span>Online banking</span></div>
      <div class="shot-body"><p>Verify your account</p>
        <div class="shot-fields"><span>Card number<i>&bull;&bull;&bull;&bull; &bull;&bull;&bull;&bull; &bull;&bull;&bull;&bull;</i></span><span>Password<i>&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;</i></span></div>
        <em>Verify now</em></div></div>`,
    parcel: `<div class="shot-site parcel"><div class="shot-head"><b>Parcel Desk</b><span>Redelivery</span></div>
      <div class="shot-body"><p>Customs fee due: $1.99</p>
        <div class="shot-fields"><span>Card number<i>&bull;&bull;&bull;&bull; &bull;&bull;&bull;&bull; &bull;&bull;&bull;&bull;</i></span><span>Expiry<i>MM/YY</i></span><span>CVV<i>&bull;&bull;&bull;</i></span></div>
        <em>Pay $1.99</em></div></div>`,
  };
  /* What the card says while it looks, as the extension does, and for how long. */
  const STEPS = [["Checking the sender and the wording", 400],
    ["AI agent opening the link in a separate browser", 600],
    ["Taking a screenshot and reading the page", 650]];
  const FIRST = 2, TOUR = [2, 1, 3];   // the email that is open at first, and what the paw opens in turn
  const mail = $("demoMail"), message = $("demoMessage"), card = $("demoCard"), cat = $("demoCat");
  const catWords = cat.querySelector("span");
  const onePane = window.matchMedia("(max-width: 77.5em)");
  let open = FIRST, timers = [], guide;
  const steps = card.querySelector(".steps"), shot = card.querySelector(".shot");
  const rows = () => $("demoList").querySelectorAll("button");
  const reading = () => mail.classList.contains("reading");
  // Shows the cat's button, or the answer it gave.
  function show(state) {
    timers.forEach(clearTimeout);
    timers = [];
    const looking = state === "checking" && !!MAIL[open].visit && !reduceMotion;
    card.hidden = state !== "answer" && !looking;
    cat.hidden = !card.hidden;
    card.classList.toggle("looking", looking);
    // Not `disabled`, which would take the keyboard off the button while it checks.
    if (state === "checking") cat.setAttribute("aria-disabled", "true");
    else cat.removeAttribute("aria-disabled");
    catWords.textContent = state === "checking" ? "Checking this message\u2026" : "Check this email";
    if (guide) guide.pulse();
  }
  const checking = () => cat.hasAttribute("aria-disabled");
  // On to `el`, when the thing just pressed has made way for it. Firefox moves the page
  // for the keyboard only when none of `el` shows, so ask for all of it.
  function goOn(el, { detail }) {
    el.focus({ preventScroll: detail > 0 });
    if (!detail) el.scrollIntoView({ block: "nearest", behavior: "instant" });
  }
  function read(index) {
    open = index;
    const m = MAIL[index];
    [...rows()].forEach((b, i) => b.setAttribute("aria-current", String(i === index)));
    const from = make("div", "", "from"), who = make("div"), face = make("i", m.from[0]), subject = make("h4", m.subject, "subject");
    subject.tabIndex = -1;   // the keyboard comes here when the list makes way for the email
    face.setAttribute("aria-hidden", "true");
    who.append(make("b", m.from), make("br"), make("span", m.address));
    from.append(face, who);
    message.replaceChildren(subject, from, ...m.body.map(line => make("p", line)));
    if (m.button) message.append(make("span", m.button, "pay"));
    mail.classList.add("reading");
    show("unread");
  }
  // The screenshot of where the link goes, if it has one.
  function drawVisit(m) {
    shot.hidden = !m.visit;
    if (!m.visit) return;
    shot.querySelector(".shot-url").textContent = m.visit.url;
    shot.querySelector(".shot-page").innerHTML = PAGES[m.visit.page];
    shot.querySelector(".shot-window").setAttribute("aria-label", `Screenshot of ${m.visit.url}: ${m.visit.what}`);
    shot.querySelector("figcaption span").textContent = m.visit.saw;
  }
  // The card while it looks, one step after another, for an email with a link.
  function investigate(then) {
    const m = MAIL[open];
    card.className = "result-card looking";
    card.querySelector(".answer").textContent = "Checking this email";
    card.querySelector(".do").textContent = "";
    card.querySelector("ul").replaceChildren();
    drawVisit(m);
    shot.dataset.at = "0";
    steps.hidden = false;
    steps.replaceChildren(...STEPS.map(([words]) => make("li", words)));
    let at = 0;
    const step = () => {
      [...steps.children].forEach((li, i) => { li.className = i < at ? "done" : i === at ? "now" : ""; });
      shot.dataset.at = String(at);
      if (at === STEPS.length) return then();
      timers.push(setTimeout(step, STEPS[at++][1]));
    };
    step();
  }
  const lookTime = () => MAIL[open].visit && !reduceMotion ? STEPS.reduce((all, [, ms]) => all + ms, 0) : 700;
  function answer() {
    const m = MAIL[open];
    card.className = "result-card " + m.tone;
    steps.hidden = true;
    drawVisit(m);
    delete shot.dataset.at;
    card.querySelector(".answer").textContent = m.answer;
    card.querySelector(".do").textContent = m.advice;
    card.querySelector("ul").replaceChildren(...m.rows.map(([kind, name, found]) => {
      const li = make("li");
      li.append(mark(kind), make("b", name), make("span", found));
      return li;
    }));
    show("answer");
  }

  $("demoList").append(...MAIL.map((m, i) => {
    const li = make("li"), button = make("button");
    button.type = "button";
    button.append(make("b", m.from), make("time", m.time), make("span", m.subject, "line first"), make("span", m.body[0], "line"));
    button.addEventListener("click", e => {
      read(i);
      // With one pane the list is gone now, so the keyboard goes on to the email.
      if (onePane.matches) goOn(message.querySelector(".subject"), e);
    });
    li.append(button);
    return li;
  }));
  // Shows the checking, then the answer. `done` runs once the answer is there, and not if the visitor moves on first.
  function check(done = () => {}) {
    show("checking");
    const finish = () => { answer(); done(); };
    if (card.hidden) timers.push(setTimeout(finish, reduceMotion ? 0 : 700));
    else investigate(finish);
  }
  cat.addEventListener("click", e => {
    if (checking()) return;
    guide.finish();
    // The cat makes way for the card when it opens a link, and the keyboard goes along.
    const onCat = [cat, document.body].includes(document.activeElement);
    check(() => {
      // The keyboard goes on to the answer only if it hasn't gone somewhere else while the cat looked.
      const waiting = [cat, document.body, card, $("demoClose")].includes(document.activeElement);
      if (!waiting) return;
      $("demoClose").focus({ preventScroll: true });
      // From the keyboard, the answer is brought into view too.
      if (!e.detail) card.scrollIntoView({ block: card.offsetHeight > innerHeight ? "start" : "nearest", behavior: "instant" });
    });
    if (onCat && !card.hidden) $("demoClose").focus({ preventScroll: true });
  });
  $("demoClose").addEventListener("click", e => { show("unread"); goOn(cat, e); });
  function toList() {
    mail.classList.remove("reading");
    guide.pulse();
  }
  $("demoBack").addEventListener("click", e => { toList(); goOn(rows()[open], e); });
  read(FIRST);   // one email is open already, so the answer is one click on the cat away

  const eyes = $("demoEyes");
  guide = guideOf($("demo"), {
    beside: () => !onePane.matches,
    async play(hand) {
      // Nobody asked for these answers, so a screen reader stays quiet.
      card.setAttribute("aria-live", "off");
      for (const index of TOUR) {
        // The open email still waits for its answer the first time round.
        if (index !== open || !card.hidden) {
          if (reading() && onePane.matches) { await hand.press($("demoBack")); toList(); }
          await hand.press(rows()[index]);
          read(index);
        }
        await hand.wait(700);
        await hand.press(cat);
        const link = !!MAIL[open].visit;
        // It stays a little longer on the screenshot, so there is time to read it.
        await new Promise((go, stop) => { check(go); hand.wait(lookTime() + 1000).catch(stop); });
        await hand.wait(link ? 4400 : 3200);
      }
    },
    // The email, the way back to the list when only one pane fits, then the cat.
    next: () => reading() && !cat.hidden ? cat : reading() && onePane.matches ? $("demoBack") : rows()[FIRST],
    stopped() {
      // Nothing changes by itself once the visitor is here.
      if (checking()) show("unread");
      card.removeAttribute("aria-live");
    },
    look(x, y) {
      const box = eyes.ownerSVGElement.getBoundingClientRect();
      if (reduceMotion || !box.width) return;
      const across = x - box.left - box.width / 2, down = y - box.top - box.height * 0.75, far = Math.hypot(across, down) || 1;
      eyes.style.transform = `translate(${across / far * 8 - 2}px, ${down / far * 5 - 5}px)`;
    },
  });
  guide.pulse();
  onePane.addEventListener("change", guide.pulse);

  /* The cat that looks over the inbox hops twice when it first comes into view,
     and once, smaller, each time the mouse goes over it. Not with less motion. */
  const peek = eyes.ownerSVGElement, perch = peek.parentElement;
  function hop(time, ...heights) {
    const jumps = heights.flatMap(high => [
      { transform: "translateY(0)", easing: "ease-out" }, { transform: `translateY(-${high}px)`, easing: "ease-in" }]);
    peek.animate([...jumps, { transform: "translateY(0)" }], time);
  }
  if (reduceMotion) return;
  // The box it sits in stays put, so a hop can't carry the cat out from under the mouse and start another.
  perch.addEventListener("pointerenter", e => {
    if (e.pointerType === "mouse" && !peek.getAnimations().length) hop(360, 7);
  });
  if (!("IntersectionObserver" in window)) return;
  // Not while it is still at the very bottom of the window, where nobody would see it.
  const sight = new IntersectionObserver(es => {
    if (!es.some(e => e.intersectionRatio >= 0.9)) return;
    sight.disconnect();
    hop(900, 16, 10);
  }, { threshold: 0.9, rootMargin: "0px 0px -15% 0px" });
  sight.observe(perch);
}

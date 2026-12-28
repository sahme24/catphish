/* What is different on a copy of CatPhish on somebody's own computer. Only
   loaded there (threadline/local.py). The website never asks for this file. */

const CatPhishLocal = {
  /* Ask before something that can't be taken back. Resolves to true or false.
     The words of the link warning come from the server. */
  ask({ title, words, yes, opener }) {
    const box = document.createElement("dialog"), head = document.createElement("h2"),
      text = document.createElement("p"), row = document.createElement("div"),
      go = document.createElement("button"), stop = document.createElement("button");
    box.className = "local-ask";
    head.id = "localAskTitle";
    text.id = "localAskWords";
    box.setAttribute("aria-labelledby", head.id);
    box.setAttribute("aria-describedby", text.id);
    head.textContent = title;
    text.textContent = words;
    row.className = "local-buttons";
    go.type = stop.type = "button";
    go.className = "btn primary";
    stop.className = "btn";
    go.textContent = yes;
    stop.textContent = "Cancel";
    stop.autofocus = true;
    go.onclick = () => box.close("yes");
    stop.onclick = () => box.close();
    row.append(go, stop);
    box.append(head, text, row);
    document.body.append(box);
    return new Promise(done => {
      box.onclose = () => {
        box.remove();
        if (opener) opener.focus({ preventScroll: true });
        done(box.returnValue === "yes");
      };
      box.showModal();
    });
  },

  async post(address, body) {
    let r, data = {};
    try {
      r = await fetch(address, { method: "POST", headers: { "Content-Type": "application/json" },
                                 body: JSON.stringify(body) });
      data = await r.json();
    } catch { /* No whole answer arrived: handled below. */ }
    if (r && r.ok) return data;
    if (r && r.status === 428) return { warning: data.detail.message };
    throw new Error("CatPhish didn't answer. Check that it's still running, then try again.");
  },

  /* ------------------------------------------------------- the scan page */

  /* The links nothing has opened yet, in renderAsk(). */
  describe(links, skipped) {
    const left = links.filter(l => !l.opened), one = skipped === 1;
    document.getElementById("askTitle").textContent = one ? "A link in this message" : "Links in this message";
    document.getElementById("askWhy").textContent = !skipped ? ""
      : `We haven't opened ${one ? "this link" : "these links"}.`
        + (left.length ? ` ${one ? "It opens" : "Each one opens"} in a separate browser, not in yours.` : "");
    links.forEach((l, i) => {
      const box = document.getElementById(`askLink${i}`);
      if (!l.personal || !box) return;
      const note = document.createElement("small");
      note.className = "local-personal";
      note.textContent = "This one may be personal, or work only once. Opening it can use it up, "
        + "confirm a request or change a setting.";
      box.after(note);
    });
  },

  opens: false,    // what the page says now. A scan sends it along.

  words(opens) {
    this.opens = opens;
    const stays = "CatPhish reads your message on this computer and doesn't save it. We check the websites and some "
      + "links in it with threat services. If an AI is set up, a filtered excerpt and our findings go to that "
      + "AI company. " + (opens ? "Every scan also opens links, which tells the sender you got the message."
                                : "We only open a link when you press its button.");
    document.getElementById("scanPrivacy").textContent = stays;
    const terms = document.createElement("a");    // on a phone these are the only words about them
    terms.href = "/terms";
    terms.target = "_blank";
    terms.rel = "noopener";
    terms.textContent = "terms";
    document.getElementById("quickTerms").replaceChildren(stays + " By checking you agree to the ", terms, ".");
    document.getElementById("visitsHelp").textContent = opens
      ? "Links open in a separate browser during every scan."
      : "A link only opens when you press its button.";
  },

  scanPage(opens) {
    // That page is about the website, not about this copy.
    document.querySelector('#hintTerms a[href="/privacy"]').remove();
    document.getElementById("shotsNote").textContent =
      "Links open in a throwaway browser on this computer, never in yours.";
    const row = document.createElement("div");
    row.className = "local-visits";
    row.innerHTML = `<label><input type="checkbox" id="visitsOn" aria-describedby="visitsHelp">
      <span>Open links on every scan</span></label><p id="visitsHelp" role="status"></p>`;
    document.getElementById("error").before(row);
    const box = document.getElementById("visitsOn");
    box.checked = opens;
    this.words(opens);
    box.onchange = async () => {
      const wanted = box.checked;
      box.disabled = true;
      try {
        let reply = await this.post("/api/local/links", { on: wanted });
        if (reply.warning) {
          const yes = await this.ask({ title: "Open links on every scan?", words: reply.warning, yes: "Turn it on" });
          reply = yes ? await this.post("/api/local/links", { on: true, understood: true }) : { opens_links: false };
        }
        box.checked = reply.opens_links;
        this.words(reply.opens_links);
      } catch (e) {
        box.checked = !wanted;
        document.getElementById("visitsHelp").textContent = e.message;
      }
      box.disabled = false;
      box.focus({ preventScroll: true });
    };
  },

  /* ---------------------------------------------------- the history page */

  historyPage(count, showCases) {
    const place = document.getElementById("count");
    if (!count) return;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn local-delete";
    button.textContent = "Delete all history";
    const said = document.createElement("p");
    said.className = "local-said";
    said.setAttribute("role", "status");
    said.tabIndex = -1;
    place.after(button);
    document.querySelector(".table-scroll").before(said);
    button.onclick = async () => {
      const yes = await this.ask({
        title: "Delete all history?", yes: "Delete all history", opener: button,
        words: "This deletes every case saved on this computer. You can't undo it. Your trusted and blocked senders stay.",
      });
      if (!yes) return;
      button.disabled = true;
      try {
        await this.post("/api/local/delete-history", {});
      } catch (e) {
        button.disabled = false;
        said.textContent = e.message;
        return;
      }
      button.remove();
      await showCases();
      said.textContent = "Your history is deleted.";
      said.focus({ preventScroll: true });   // the pressed button is gone
    };
  },
};

document.head.insertAdjacentHTML("beforeend", `<style>
  .local-ask{width:min(440px,calc(100vw - 32px));padding:22px;border:1px solid var(--line-strong);border-radius:14px;
    background:var(--bg-soft);color:var(--ink);}
  .local-ask::backdrop{background:rgb(0 0 0 / .6);}
  .local-ask h2{margin:0 0 10px;font-size:1.375rem;line-height:1.2;}
  .local-ask p{margin:0;font-size:1rem;line-height:1.5;}
  .local-buttons{display:flex;flex-wrap:wrap;gap:10px;margin-top:20px;}
  .local-buttons .btn{min-height:44px;}
  .local-visits{margin:14px 0 0;padding-top:12px;border-top:1px solid var(--line);}
  html[data-device="phone"] .local-visits{order:4;margin-bottom:14px;}
  html[data-device="phone"] #scanPrivacy{display:none;}   /* the same words are above the message */
  .local-visits label{display:inline-flex;align-items:center;gap:10px;min-height:44px;font-size:0.9375rem;font-weight:500;cursor:pointer;}
  .local-visits input{width:20px;height:20px;margin:0;accent-color:var(--primary);}
  .local-visits p{margin:0;font-size:0.8125rem;line-height:1.5;color:var(--dim);}
  .local-personal{display:block;margin-top:6px;font-size:0.8125rem;line-height:1.5;color:var(--dim);}
  .local-delete{margin-left:auto;}
  .local-said:not(:empty){margin:0;padding:14px 18px;font-size:0.9375rem;}
</style>`);

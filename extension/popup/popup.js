const scanInput = document.getElementById("scanInput");
const scanButton = document.getElementById("scanButton");
const resultBox = document.getElementById("resultBox");
const recentList = document.getElementById("recentList");

const consent = document.getElementById("consent");
const withdraw = document.getElementById("withdraw");
const accept = document.getElementById("accept");
const cancel = document.getElementById("cancel");
let consentEpoch = 0;

document.getElementById("policy").href = CatPhishPrivacy.policy;
for (const text of CatPhishPrivacy.disclosure) {
  const p = document.createElement("p");
  p.textContent = text;
  document.getElementById("disclosure").append(p);
}

function notice(text) {
  resultBox.textContent = text;
  resultBox.classList.remove("hidden");
}

function showDisclosure(show) {
  consent.hidden = !show;
  scanButton.hidden = show;
  scanInput.readOnly = show;
  if (show) {
    resultBox.classList.add("hidden");
    consent.focus();
  }
}

cancel.addEventListener("click", () => {
  showDisclosure(false);
  scanInput.focus();
});

accept.addEventListener("click", async (event) => {
  if (!event.isTrusted || consent.hidden) return;
  accept.disabled = true;
  try {
    await CatPhishPrivacy.accept();
    if (consent.hidden) return;
    showDisclosure(false);
    withdraw.hidden = false;
    scan();
  } catch {
    notice("Could not save consent. Nothing was sent.");
  } finally {
    accept.disabled = false;
  }
});

withdraw.addEventListener("click", async () => {
  withdraw.disabled = true;
  try {
    await chrome.storage.local.remove("scanConsent");
    await chrome.storage.session.clear();
    await loadRecentScans();
    notice("Consent withdrawn. Local results cleared. This does not delete signed-in account history.");
  } catch {
    notice("Could not confirm removal. Reopen CatPhish and try again.");
  } finally {
    withdraw.disabled = false;
  }
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !changes.scanConsent) return;
  withdraw.hidden = changes.scanConsent.newValue !== CatPhishPrivacy.version;
  if (withdraw.hidden) {
    consentEpoch++;
    showDisclosure(false);
    scanInput.value = "";
    resultBox.replaceChildren();
    recentList.replaceChildren();
  }
});

// Same strings as threadline/playbooks.py VERDICT_LABELS (full) plus short
// forms for the narrow recent-scans list. Never "clean".
const LABELS = {
  malicious: { full: "High risk — do not interact", short: "High risk" },
  suspicious: { full: "Looks unusual — verify another way", short: "Looks unusual" },
  clean: { full: "No strong signals found", short: "No strong signals" },
};

function verdictBadge(data, compact = false) {
  const verdict = LABELS[data?.verdict] ? data.verdict : "suspicious";
  const words = compact ? LABELS[verdict].short : (data?.label || LABELS[verdict].full);
  return verdict === "clean" && data.limited
    ? `<span class="badge suspicious">${esc(words)} · Limited checks</span>`
    : `<span class="badge ${verdict}">${esc(words)}</span>`;
}

function listHtml(items, tag) {
  return Array.isArray(items) && items.length
    ? `<${tag}>${items.map((i) => `<li>${esc(i)}</li>`).join("")}</${tag}>`
    : "";
}

// The action plan from the server (threadline/playbooks.py): the first
// three parts shown, "if you already clicked" collapsed but easy to spot.
function planHtml(data) {
  const verify = data?.verify ? `<div class="verify"><b>Check safely:</b> ${esc(data.verify)}</div>` : "";
  const plan = data?.plan;
  if (!plan) return verify;
  const h = plan.headings || {};
  const contacts = (plan.contacts || [])
    .map((c) => `<li><b>${esc(c.who)}:</b> ${esc(c.how)}</li>`)
    .join("");
  return `
    ${verify}
    <div class="plan">
      <h3>${esc(h.wants || "What this message wants you to do")}</h3>
      <p>${esc(plan.wants)}</p>
      <h3>${esc(h.next_steps || "What to do in the next 5 minutes")}</h3>
      ${listHtml(plan.next_steps, "ol")}
      <h3>${esc(h.dont || "What NOT to do")}</h3>
      ${listHtml(plan.dont, "ul")}
      <details class="clicked">
        <summary>${esc(h.if_clicked || "If you already clicked, replied or paid")}</summary>
        ${listHtml(plan.if_clicked, "ol")}
      </details>
      ${contacts ? `<h3>${esc(h.contacts || "Who to contact")}</h3><ul>${contacts}</ul>` : ""}
    </div>`;
}

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function safeHttpUrl(url) {
  try {
    const parsed = new URL(String(url || ""));
    return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : "#";
  } catch {
    return "#";
  }
}

async function loadRecentScans() {
  const { recentScans = [] } = await chrome.storage.session.get("recentScans");
  recentList.innerHTML = recentScans.length
    ? recentScans
        .slice(0, 4)
        .map((item) => {
          return `
          <li class="recent-item">
            <span class="recent-label">${esc(item?.label || "Scanned message")}</span>
            ${verdictBadge(item, true)}
          </li>`;
        })
        .join("")
    : `<li class="recent-item">No scans yet</li>`;
}

scanButton.addEventListener("click", async () => {
  try {
    if (await CatPhishPrivacy.granted()) scan();
    else showDisclosure(true);
  } catch {
    notice("Could not check consent. Nothing was sent.");
  }
});

function scan() {
  const epoch = consentEpoch;
  const text = scanInput.value.trim();
  if (!text) return;

  scanButton.disabled = true;
  scanButton.textContent = "Scanning...";
  resultBox.classList.add("hidden");

  chrome.runtime.sendMessage(
    { type: "SCAN_TEXT", payload: { text } },
    async (res) => {
      scanButton.disabled = false;
      scanButton.textContent = "Scan a message";
      if (epoch !== consentEpoch) return;
      resultBox.classList.remove("hidden");

      if (!res || !res.ok) {
        if (res?.needsAuth) {
          const loginHref = safeHttpUrl(res.loginUrl);
          resultBox.innerHTML = `
            <div class="badge suspicious">Sign in required</div>
            <div>${esc(res.error || "Sign in on CatPhish to scan messages.")}</div>
            <a class="auth-link" href="${esc(loginHref)}" target="_blank" rel="noopener noreferrer">Sign in to CatPhish &rarr;</a>
          `;
          return;
        }
        resultBox.innerHTML = `<div class="badge malicious">Error</div><div>${esc(res?.error || "Could not reach CatPhish API.")}</div>`;
        return;
      }

      const summary = res.data?.summary || "";
      const reasons = Array.isArray(res.data?.reasons) ? res.data.reasons : [];
      const reasonItems = reasons.map((r) => `<li>${esc(r)}</li>`).join("");
      resultBox.innerHTML = `
        ${verdictBadge(res.data)}
        <div class="coverage">${esc(res.data.coverage)}</div>
        ${res.data.hasAiSummary ? `<div>${esc(summary)}</div>` : ""}
        ${res.data.tier === "anonymous" ? `<a class="auth-link" href="${esc(safeHttpUrl(res.data.loginUrl))}" target="_blank" rel="noopener noreferrer">Sign in, then scan again</a>` : ""}
        ${reasonItems ? `<ul>${reasonItems}</ul>` : ""}
        ${planHtml(res.data)}
      `;
      await loadRecentScans();
    }
  );
}

CatPhishPrivacy.granted().then((granted) => {
  withdraw.hidden = !granted;
  if (granted) loadRecentScans();
  else recentList.textContent = "No scans yet";
});

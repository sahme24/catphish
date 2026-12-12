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

function verdictBadge(data) {
  const verdict = ["clean", "suspicious", "malicious"].includes(data?.verdict) ? data.verdict : "suspicious";
  return verdict === "clean" && data.limited
    ? '<span class="badge suspicious">Low risk · Limited checks</span>'
    : `<span class="badge ${verdict}">${verdict}</span>`;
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
            ${verdictBadge(item)}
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

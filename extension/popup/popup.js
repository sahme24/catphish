const scanInput = document.getElementById("scanInput");
const scanButton = document.getElementById("scanButton");
const resultBox = document.getElementById("resultBox");
const recentList = document.getElementById("recentList");

const consent = document.getElementById("consent");
const withdraw = document.getElementById("withdraw");
const accept = document.getElementById("accept");
const cancel = document.getElementById("cancel");
let consentEpoch = 0;
let cancelJob = null;
const image = document.getElementById("scanImage");
const clearImage = document.getElementById("clearImage");
const progress = document.createElement("div");
progress.className = "cp-progress";
progress.setAttribute("role", "status");
progress.hidden = true;
resultBox.before(progress);
const style = document.createElement("style");
style.textContent = CatPhishPanel.css;
document.head.append(style);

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
  image.disabled = show || Boolean(scanInput.value.trim());
  clearImage.disabled = show;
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
    if (cancelJob) cancelJob();
    cancelJob = null;
    image.value = "";
    busy(false);
    showDisclosure(false);
    scanInput.value = "";
    toggleInput();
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

function node(tag, text, className) {
  const el = document.createElement(tag);
  if (text) el.textContent = text;
  if (className) el.className = className;
  return el;
}
function badge(data, compact = false) {
  const verdict = Object.hasOwn(LABELS, data?.verdict) ? data.verdict : "suspicious";
  const words = compact ? LABELS[verdict].short : data.label || LABELS[verdict].full;
  return verdict === "clean" && data.limited
    ? node("span", words + " · Limited checks", "badge suspicious")
    : node("span", words, "badge " + verdict);
}
function signIn() {
  const a = node("a", "Sign in to CatPhish →", "auth-link");
  a.href = "https://catphishai.com/login?next=/scan";
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  return a;
}

function actions(data) {
  const box = node("div", "", "plan");
  box.append(node("div", "Check safely · " + data.verify, "verify"));
  const plan = data.plan;
  if (!plan) {
    if (data.nextStep) box.append(node("p", data.nextStep));
    return box;
  }
  if (plan.wants) box.append(node("h3", plan.headings.wants || "What they want"), node("p", plan.wants));
  for (const key of ["next_steps", "dont", "if_clicked", "contacts"]) {
    const items = plan[key];
    if (!items.length) continue;
    const list = node(key === "next_steps" ? "ol" : "ul");
    for (const item of items) list.append(node("li", key === "contacts" ? item.who + " · " + item.how : item));
    const title = plan.headings[key] || key.replaceAll("_", " ");
    if (key === "if_clicked" || key === "contacts") {
      const section = node("details", "", "clicked");
      section.append(node("summary", title), list);
      box.append(section);
    } else box.append(node("h3", title), list);
  }
  return box;
}

async function loadRecentScans() {
  const epoch = consentEpoch;
  const { recentScans = [] } = await chrome.storage.session.get("recentScans");
  if (epoch !== consentEpoch) return;
  recentList.replaceChildren();
  for (const item of recentScans.slice(0, 4)) {
    const row = node("li", "", "recent-item");
    row.append(node("span", item.label, "recent-label"), badge(item, true));
    recentList.append(row);
  }
  if (!recentList.children.length) recentList.append(node("li", "No scans yet", "recent-item"));
}

function toggleInput() {
  scanInput.disabled = !!image.files.length;
  image.disabled = !!scanInput.value.trim();
  clearImage.hidden = !image.files.length;
  scanButton.textContent = image.files.length ? "Scan screenshot" : "Scan a message";
}
scanInput.addEventListener("input", toggleInput);
image.addEventListener("change", toggleInput);
clearImage.addEventListener("click", () => { image.value = ""; toggleInput(); });

function busy(on) {
  scanButton.disabled = on;
  if (on) {
    scanInput.disabled = image.disabled = clearImage.disabled = true;
    scanButton.textContent = "Checking…";
  } else {
    progress.hidden = true;
    clearImage.disabled = false;
    toggleInput();
  }
}

function render(data) {
  const epoch = consentEpoch;
  const panel = CatPhishPanel.evidence(data, (show, fail) => {
    if (cancelJob) return fail("A scan is in progress.");
    busy(true);
    try {
      cancelJob = CatPhishPanel.run({ type: "INVESTIGATE", case: data.case }, show, res => {
        if (epoch !== consentEpoch) return;
        cancelJob = null;
        busy(false);
        if (!res.ok) return fail(res.error);
        render({ ...res.data, visits: data.visits, local: data.local });
      });
    } catch { busy(false); fail("Reopen CatPhish to investigate."); }
  });
  resultBox.replaceChildren(badge(data), node("div", `Risk ${data.score}/100 · ${data.coverage}`, "coverage"), panel);
  if (data.reasonItems?.length) {
    const list = node("ul");
    for (const reason of data.reasons) list.append(node("li", reason));
    resultBox.append(list);
  }
  resultBox.append(actions(data), node("p", "A second opinion, not a guarantee."));
  if (data.tier === "anonymous") resultBox.append(signIn());
  resultBox.classList.remove("hidden");
  loadRecentScans();
}

scanButton.addEventListener("click", async () => {
  if (!scanInput.value.trim() && !image.files.length) return notice("Paste a message or choose a screenshot.");
  if (image.files[0]?.size > 5242880) return notice("Choose a screenshot up to 5 MB.");
  try {
    if (await CatPhishPrivacy.granted()) scan();
    else showDisclosure(true);
  } catch {
    notice("Could not check consent. Nothing was sent.");
  }
});

async function scan() {
  const epoch = consentEpoch;
  const file = image.files[0];
  const text = scanInput.value.trim();
  if (cancelJob || (!text && !file)) return;
  busy(true);
  resultBox.replaceChildren();
  resultBox.classList.add("hidden");
  progress.textContent = file ? "Reading the screenshot…" : "Checking your message…";
  progress.hidden = false;
  try {
    const local = file ? [] : CatPhishPanel.localChecks(text);
    const payload = file ? { image: await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = reject;
      reader.readAsDataURL(file);
    }) } : { text };
    if (epoch !== consentEpoch) return;
    cancelJob = CatPhishPanel.run({ type: file ? "SCAN_IMAGE" : "SCAN_TEXT", payload },
      status => { progress.textContent = status; }, res => {
        if (epoch !== consentEpoch) return;
        cancelJob = null;
        busy(false);
        if (!res.ok) {
          notice(res.error || "Couldn't complete this check.");
          if (res.needsAuth) resultBox.append(node("br"), signIn());
          return;
        }
        render({ ...res.data, local });
      });
  } catch {
    busy(false);
    notice("Could not start this check. Reopen CatPhish and try again.");
  }
}

CatPhishPrivacy.granted().then(granted => {
  withdraw.hidden = !granted;
  if (granted) loadRecentScans();
  else recentList.textContent = "No scans yet";
});

const scanInput = document.getElementById("scanInput");
const scanButton = document.getElementById("scanButton");
const resultBox = document.getElementById("resultBox");
const recent = document.getElementById("recent");
const recentList = document.getElementById("recentList");

const consent = document.getElementById("consent");
const withdraw = document.getElementById("withdraw");
const accept = document.getElementById("accept");
const cancel = document.getElementById("cancel");
let consentEpoch = 0;
let cancelJob = null;
const image = document.getElementById("scanImage");
const clearImage = document.getElementById("clearImage");
const imageName = document.getElementById("imageName");
const imageHint = imageName.textContent;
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

function notice(text, className = "notice error") {
  resultBox.textContent = text;
  resultBox.className = className;
  compact(false);
}

// Folds the text box away to make room for the consent step or a result.
function compact(on) {
  document.body.classList.toggle("compact", on);
  scanInput.scrollTop = 0;
}

function showDisclosure(show) {
  consent.hidden = !show;
  compact(show);
  document.body.classList.toggle("asking", show);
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
    noRecentScans();
    notice("Consent withdrawn. Local results cleared. This does not delete signed-in account history.", "notice");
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
    resultBox.className = "hidden";
    noRecentScans();
  }
});

// Same strings as threadline/outcome.py. Never "clean".
const LABELS = { malicious: "Likely scam", suspicious: "Be careful", clean: "Nothing found" };

function node(tag, text, className) {
  const el = document.createElement(tag);
  if (text) el.textContent = text;
  if (className) el.className = className;
  return el;
}
function badge(data) {
  const verdict = Object.hasOwn(LABELS, data?.verdict) ? data.verdict : "suspicious";
  return node("span", data.label || LABELS[verdict], "badge " + verdict + (data.checksOnly ? " checks-only" : ""));
}
// Sign-in opens in a tab and closes itself when done. With retry, the check
// that needed it runs again if this popup is still open by then.
let retryAfterSignIn = false;
function signIn(text = "Sign in to CatPhish →", className = "auth-link sign-in", retry = false) {
  const button = node("button", text, className);
  button.type = "button";
  button.addEventListener("click", event => {
    if (!event.isTrusted) return;
    retryAfterSignIn = retry;
    chrome.runtime.sendMessage({ type: "SIGN_IN" }, () => void chrome.runtime.lastError);
  });
  return button;
}

// A used-up guest allowance is a next step, not an error. It never says how
// scans are counted.
function signInFree(auth) {
  const box = node("div", "", "signin-offer");
  box.append(
    node("h2", auth ? "Sign in to scan" : "Sign in free to keep scanning"),
    node("p", auth ? "Sign in free to check this message."
      : "You've used the free scans you get without an account. Signing in is free and takes a few seconds."),
    signIn("Sign in free", "cta", true));
  resultBox.replaceChildren(box);
  resultBox.className = "notice";
  compact(true);
}

const accountRow = document.getElementById("account");
async function showAccount() {
  const { account } = await chrome.storage.local.get("account");
  accountRow.hidden = !account?.token;
}
document.getElementById("signOut").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "SIGN_OUT" }, () => { void chrome.runtime.lastError; showAccount(); });
});
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.account) showAccount();
});
chrome.runtime.onMessage.addListener((message, sender) => {
  if (sender.id !== chrome.runtime.id || message?.type !== "CATPHISH_SIGNED_IN") return;
  showAccount();
  const again = retryAfterSignIn;
  retryAfterSignIn = false;
  if (again && !cancelJob && (scanInput.value.trim() || image.files.length)) scan();
});
showAccount().catch(() => {});

function actions(data) {
  const box = node("div", "", "plan");
  const verify = node("p", "", "verify");
  verify.append(node("b", "Check safely: "), data.verify);
  box.append(verify);
  const plan = data.plan;
  if (!plan) {
    if (data.nextStep) box.append(node("p", data.nextStep));
    return box;
  }
  if (plan.wants) box.append(node("h3", plan.headings.wants || "What they want"), node("p", plan.wants));
  for (const key of ["next_steps", "dont", "if_clicked", "contacts"]) {
    const items = plan[key];
    if (!items.length) continue;
    const list = node(key === "next_steps" || key === "if_clicked" ? "ol" : "ul");
    for (const item of items) {
      const row = node("li", key === "contacts" ? "" : item);
      if (key === "contacts") row.append(node("b", item.who + ": "), item.how);
      list.append(row);
    }
    const title = plan.headings[key] || key.replaceAll("_", " ");
    if (key === "if_clicked" || key === "contacts") {
      const section = node("details", "", key === "if_clicked" ? "clicked urgent" : "clicked");
      section.append(node("summary", title), list);
      box.append(section);
    } else box.append(node("h3", title), list);
  }
  return box;
}

function noRecentScans() {
  recentList.replaceChildren();
  recent.hidden = true;
}

async function loadRecentScans() {
  const epoch = consentEpoch;
  const { recentScans = [] } = await chrome.storage.session.get("recentScans");
  if (epoch !== consentEpoch) return;
  recentList.replaceChildren();
  for (const item of recentScans.slice(0, 4)) {
    const row = node("li");
    row.append(node("span", item.label, "recent-label"), badge({ verdict: item.verdict, label: item.answer, checksOnly: item.checksOnly }));
    recentList.append(row);
  }
  recent.hidden = !recentList.children.length;
}

function toggleInput() {
  const file = image.files[0];
  document.body.classList.toggle("has-image", Boolean(file));
  imageName.textContent = imageName.title = file ? file.name : imageHint;
  scanInput.disabled = Boolean(file);
  image.disabled = !!scanInput.value.trim();
  clearImage.hidden = !file;
  scanButton.textContent = file ? "Check a screenshot" : "Check a message";
}
scanInput.addEventListener("input", toggleInput);
image.addEventListener("change", toggleInput);
clearImage.addEventListener("click", () => {
  image.value = "";
  toggleInput();
  image.focus(); // A hidden button drops the focus.
});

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
  const label = badge(data);
  const verdict = node("div", "", label.className.replace("badge", "verdict"));
  verdict.append(label);
  if (data.reason) verdict.append(node("div", data.reason, "reason"));
  if (data.advice) verdict.append(node("div", data.advice, "advice"));
  resultBox.replaceChildren(verdict, panel);
  if (data.reasonItems?.length) {
    const list = node("ul", "", "why");
    for (const reason of data.reasons) list.append(node("li", reason));
    resultBox.append(node("h3", data.verdict === "clean" ? "What we noticed" : "Why"), list);
  }
  resultBox.append(actions(data), node("p", "A second opinion, not a guarantee.", "fine"));
  const question = CatPhishPanel.ask(data);
  if (question) resultBox.append(question);
  resultBox.append(CatPhishPanel.rate(data));
  if (data.tier === "anonymous") resultBox.append(signIn());
  resultBox.className = "";
  compact(true);
  loadRecentScans();
}

scanButton.addEventListener("click", async () => {
  if (!scanInput.value.trim() && !image.files.length) return notice("Paste a message or choose a screenshot.");
  if (image.files[0]?.size > 5242880) return notice("Choose a screenshot up to 5 MB.");
  try {
    if (await CatPhishPrivacy.granted()) scan();
    else {
      document.getElementById("privacyTitle").textContent = await CatPhishPrivacy.heading();
      showDisclosure(true);
    }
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
  compact(true);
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
          if (res.needsAuth || res.kind === "guest_limit") return signInFree(res.kind === "auth");
          notice(res.error || "Couldn't complete this check.");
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
  else noRecentScans();
});

// The opt-in "paste this command" page guard. Turning it on asks for access to
// all sites right then. Turning it off removes the page scripts.
const guardToggle = document.getElementById("guardToggle");

async function showGuard() {
  const stored = await chrome.storage.local.get(CatPhishGuard.key);
  const allowed = await chrome.permissions.contains(CatPhishGuard.permissions).catch(() => false);
  // On but without access means the browser said no or took it back.
  if (stored[CatPhishGuard.key] === true && !allowed) await chrome.storage.local.set({ [CatPhishGuard.key]: false });
  guardToggle.checked = stored[CatPhishGuard.key] === true && allowed;
}

guardToggle.addEventListener("change", () => {
  if (guardToggle.checked) {
    // Saved first and asked at once: the browser only asks during the click,
    // and in some browsers its question closes this popup.
    chrome.storage.local.set({ [CatPhishGuard.key]: true });
    chrome.permissions.request(CatPhishGuard.permissions).then(granted => {
      if (!granted) return chrome.storage.local.set({ [CatPhishGuard.key]: false }).then(showGuard);
    }, showGuard);
    return;
  }
  CatPhishGuard.turnOff().finally(showGuard);
});

// The Chrome Web Store build leaves out the optional access this needs, so it
// has no setting to show.
const { permissions = [], optional_permissions = [] } = chrome.runtime.getManifest();
if ([...permissions, ...optional_permissions].includes("scripting")) showGuard().catch(() => {});
else guardToggle.closest(".guard").remove();

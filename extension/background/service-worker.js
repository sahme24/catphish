// CatPhish Manifest V3 Background Service Worker
import "../content/privacy.js";
import "../content/clickfix-settings.js";

// The app server itself, not catphish.web.app: that address only redirects
// here, and a redirect turns the scan's POST into a GET, which is a 405.
const DEFAULT_API_BASE = "https://catphishai.com";
// Verdicts are cached per email message for the browser session, so reopening
// a message shows its colour at once. chrome.storage.session is cleared when
// the browser closes; the TTL only bounds a very long-running session.
const CACHE_TTL_MS = 12 * 60 * 60 * 1000;
const SEVERITY_RANK = { bad: 0, warn: 1, info: 2, ok: 3 };
const VERDICT_TONE = { malicious: "bad", suspicious: "warn", clean: "ok" };

// The toolbar badge fits about four characters, so it carries a symbol and
// the full label goes in the tooltip. The lowest band gets a neutral dash,
// not a tick or "OK": no automated check can promise a message is safe.
const BADGE_CONFIG = {
  clean: { text: "–", color: "#64748B" },
  suspicious: { text: "?", color: "#F59E0B" },
  malicious: { text: "!", color: "#EF4444" },
};

// The server's result (threadline/outcome.py) sets the colour, the words and
// the advice. The stored verdict covers an answer without one.
const OUTCOMES = { likely_scam: "malicious", cant_confirm: "suspicious", nothing_found: "clean" };
const VERDICT_LABELS = {
  malicious: "Likely scam",
  suspicious: "Be careful",
  clean: "Nothing found",
};
const CHECK_STATUSES = ["done", "hit", "skipped", "failed"];
const GENERIC_VERIFY =
  "If in doubt, contact them another way. Use the number on your card or bill, " +
  "or open their official app or website yourself. Never use the links or numbers in this message.";
const PLAN_LISTS = ["next_steps", "dont", "if_clicked"];
const PLAN_HEADINGS = ["wants", "next_steps", "dont", "if_clicked", "contacts"];

function cleanText(value, max = 400) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

// Keep only the plan's known string fields, so whatever the server sends,
// the card renders a fixed shape of plain text.
function normalizePlan(plan) {
  if (!plan || typeof plan !== "object") return null;
  const out = {
    scamLabel: cleanText(plan.scam_label, 80),
    wants: cleanText(plan.wants),
    verify: cleanText(plan.verify),
    headings: {},
    contacts: [],
  };
  for (const key of PLAN_HEADINGS) out.headings[key] = cleanText(plan.headings?.[key], 80);
  for (const key of PLAN_LISTS) {
    out[key] = (Array.isArray(plan[key]) ? plan[key] : []).map((s) => cleanText(s)).filter(Boolean).slice(0, 8);
  }
  out.contacts = (Array.isArray(plan.contacts) ? plan.contacts : [])
    .map((c) => ({ who: cleanText(c?.who, 80), how: cleanText(c?.how) }))
    .filter((c) => c.who)
    .slice(0, 6);
  return out.wants || out.next_steps.length ? out : null;
}

function normalizeVerdict(verdict) {
  const upper = String(verdict || "").toUpperCase();
  if (upper === "MALICIOUS") return "malicious";
  if (upper === "SUSPICIOUS") return "suspicious";
  if (upper === "CLEAN" || upper === "LIKELY CLEAN") return "clean";
  throw scanError("server", "CatPhish did not return a valid verdict. Try again.");
}

// The whole email from Gmail's "Show original" (content/original.js), with
// attachment contents already emptied. Only something that looks like a
// delivered email, within the server's size limit, is sent as one.
function originalEmail(payload) {
  const raw = payload?.original;
  if (typeof raw !== "string" || !raw || raw.length > 1_400_000) return "";
  const head = raw.slice(0, 65536).split(/\r?\n\r?\n/, 1)[0];
  return /^Received[ \t]*:/im.test(head) && /^Message-ID[ \t]*:/im.test(head) ? raw : "";
}

function buildScanRequest(type, payload) {
  if (type === "SCAN_EMAIL") {
    const original = originalEmail(payload);
    if (original) return { raw: original, kind: "email", offline: false };
    // A display name or subject cannot create a second, forged header.
    const header = value => cleanText(value, 512).replace(/[\r\n]+/g, " ");
    const hasHeaders = Boolean(payload.sender || payload.replyTo || payload.subject);
    const lines = [];
    if (hasHeaders) {
      if (payload.sender) lines.push(`From: ${header(payload.sender)}`);
      if (payload.replyTo) lines.push(`Reply-To: ${header(payload.replyTo)}`);
      if (payload.subject) lines.push(`Subject: ${header(payload.subject)}`);
      lines.push("");
    }
    const body = cleanText(payload.bodySnippet, 2000);
    if (body) lines.push(body);
    const links = Array.isArray(payload.links)
      ? payload.links.filter((u) => typeof u === "string" && /^https?:\/\//i.test(u) && !body.includes(u) && u.length <= 4096 && !/[\r\n]/.test(u)).slice(0, 25)
      : [];
    if (links.length) {
      if (body) lines.push("");
      lines.push(...links);
    }
    return {
      raw: lines.join("\n").trim() || "(empty message)",
      kind: hasHeaders ? "email" : "sms",
      offline: false,
    };
  }

  const rawText = String(payload.text || "").trim();
  const hasEmailHeaders = /^(From|To|Subject|Date|Return-Path|Authentication-Results|Received):/i.test(rawText);
  return {
    raw: rawText,
    kind: hasEmailHeaders ? "email" : "sms",
    offline: false,
  };
}

function jpeg(shot) {
  return typeof shot === "string" && shot.length <= 550000 &&
    /^\/9j\/[a-zA-Z0-9+/]+={0,2}$/.test(shot) ? shot : "";
}

function cleanList(list, fields, max) {
  return (Array.isArray(list) ? list : []).slice(0, max)
    .map(item => Object.fromEntries(fields.map(key => [key, cleanText(item?.[key])])))
    .filter(item => item[fields[0]]);
}

function normalizeCaseResponse(caseData, apiBase, shots = []) {
  const stored = normalizeVerdict(caseData?.verdict);
  const outcome = Object.hasOwn(OUTCOMES, caseData.outcome?.key) ? caseData.outcome.key : "";
  const score = caseData?.score;
  if (!Number.isFinite(score) || score < 0 || score > 100 || !["signed_in", "anonymous"].includes(caseData?.tier)) {
    throw scanError("server", "CatPhish returned an incomplete response. Try again.");
  }

  const aiSummary = caseData?.ai_opinion?.summary;
  const summary = typeof aiSummary === "string" ? aiSummary.trim() : "";

  const findings = Array.isArray(caseData?.findings) ? caseData.findings.filter(Boolean) : [];
  const nonOk = findings.filter((f) => f.severity !== "ok");
  // Worst first: severity, then how much the finding added to the score.
  const picked = (nonOk.length ? nonOk : findings)
    .map((f, i) => ({ f, i }))
    .sort(
      (a, b) =>
        (SEVERITY_RANK[a.f.severity] ?? 2) - (SEVERITY_RANK[b.f.severity] ?? 2) ||
        (Number(b.f.weight) || 0) - (Number(a.f.weight) || 0) ||
        a.i - b.i
    )
    .map(({ f }) => f)
    .slice(0, 5);
  const reasonItems = picked
    .map((f) => {
      const title = String(f.title || "").trim();
      const detail = String(f.detail || "").trim();
      return {
        title: title || detail,
        detail: title && detail !== title ? detail : "",
        severity: ["bad", "warn", "info", "ok"].includes(f.severity) ? f.severity : "info",
      };
    })
    .filter((r) => r.title);
  const reasons = reasonItems.map((r) => (r.detail ? `${r.title}: ${r.detail}` : r.title));

  // The first thing to do now: the AI's own first action when it gave one,
  // otherwise the deterministic steps the server always sends.
  const aiActions = Array.isArray(caseData?.ai_opinion?.actions) ? caseData.ai_opinion.actions : [];
  // Then the reviewed action plan's first step, then the per-message
  // advice (which is now mostly "how to report it").
  const planSteps = Array.isArray(caseData?.action_plan?.next_steps) ? caseData.action_plan.next_steps : [];
  const advice = Array.isArray(caseData?.recommendations) ? caseData.recommendations : [];
  const nextStep =
    [...aiActions, ...planSteps, ...advice].map((s) => String(s || "").trim()).find(Boolean) || "";

  // Count sandbox outcomes without storing the raw redirect list or screenshots.
  const sandbox = Array.isArray(caseData?.sandbox) ? caseData.sandbox : [];
  const opened = sandbox.filter(item => item?.final_url && !item.error && !item.bot_blocked).length;
  const linkCount = Array.isArray(caseData?.urls) ? caseData.urls.length : null;
  const tier = caseData.tier;
  const declined = caseData.ai_declined || summary.startsWith("The AI analyst declined to review this case");
  const hasAiSummary = !declined && !caseData.ai_skipped && Boolean(summary);
  // The server's result is the one to trust. Without one (an older server),
  // the result follows the score it shows: never milder than the score's
  // band, the same bands as threadline/scanner.py.
  const band = score >= 45 ? "malicious" : score >= 20 ? "suspicious" : "clean";
  const worst = SEVERITY_RANK[VERDICT_TONE[band]] < SEVERITY_RANK[VERDICT_TONE[stored]] ? band : stored;
  // "Nothing found" needs an AI review that answered. The server applies that
  // rule to its own result; this covers an answer without one.
  const verdict = OUTCOMES[outcome] || (worst === "clean" && !hasAiSummary ? "suspicious" : worst);
  const aiStatus = declined ? "declined"
    : hasAiSummary ? "complete"
    : caseData.ai_skipped ? "skipped"
    : "no result returned";
  const sandboxStatus = sandbox.length === 1
    ? opened ? "selected link loaded for inspection" : "selected link could not be inspected"
    : sandbox.length ? `${opened} of ${sandbox.length} selected links loaded for inspection`
    : linkCount === 0 ? "no links found" : "no results returned";
  const found = linkCount ? `${linkCount} ${linkCount === 1 ? "link" : "links"} found. ` : "";
  const basic = tier === "anonymous" && !caseData.link_check && !hasAiSummary;
  const coverage = basic
    ? `Guest scan · ${found}No links opened in the sandbox. AI analysis did not run.`
    : `${tier === "anonymous" ? "Guest scan · " : ""}${found}Sandbox: ${sandboxStatus}. AI analysis: ${aiStatus}.`;
  const plan = normalizePlan(caseData?.action_plan);
  return {
    id: String(caseData?.case_id || Date.now()),
    tier,
    verdict,
    // "Nothing found by our checks": no AI review answered, or a check
    // couldn't finish. Shown in a neutral colour, never the green.
    checksOnly: verdict === "clean" && caseData.outcome?.tone === "neutral",
    label: (outcome && (cleanText(caseData.outcome.label, 80) || cleanText(caseData.verdict_label, 80))) || VERDICT_LABELS[verdict],
    advice: outcome ? cleanText(caseData.outcome.advice) : "",
    // What "Was this right?" sends back: the case number and these four.
    answer: { verdict: String(caseData.verdict).toUpperCase(), outcome, kind: caseData.kind === "sms" ? "sms" : "email" },
    verify: cleanText(caseData?.verification_step) || plan?.verify || GENERIC_VERIFY,
    plan,
    score,
    summary,
    coverage,
    visits: sandbox.slice(0, 5).map((item, index) => {
      const domain = cleanText(item?.landed_on, 255) || hostname(item?.final_url) || hostname(item?.url) || "Selected link";
      const status = item?.bot_blocked ? "Challenge page"
        : item?.error === "timeout" ? "Timed out"
        : item?.error === "skipped" ? "Skipped"
        : item?.error === "unavailable" ? "Unavailable"
        : item?.error || !item?.final_url ? "Could not inspect" : "Loaded";
      const hosts = (Array.isArray(item?.redirects) ? item.redirects : [])
        .slice(0, 6).flatMap(hop => [hostname(hop?.from), hostname(hop?.to)]);
      const path = [hostname(item?.url), ...hosts, hostname(item?.final_url)].filter(Boolean);
      const shot = shots[index];
      // The server's own plain sentence for a link it couldn't look behind
      // (a sign-in page, a dead site). Never the browser's error or the
      // page's own words. Where there is one, it stands in for the signal.
      const note = cleanText(item?.note, 200);
      return {
        domain, status, note,
        path: path.filter((host, i) => host !== path[i-1]).join(" → "),
        signal: note ? "" : cleanText(item?.threat_signals?.[0], 180),
        jpeg: jpeg(shot),
      };
    }),
    checks: cleanList(caseData.checks, ["name", "status", "detail"], 12)
      .map(check => ({ ...check, status: CHECK_STATUSES.includes(check.status) ? check.status : "skipped" })),
    leftDevice: cleanList(caseData.left_device, ["to", "what"], 12),
    aiLimitReached: caseData.ai_status === "limit_reached",
    refreshAt: cleanText(caseData.refresh_at, 40),
    hasAiSummary,
    reasons,
    reasonItems,
    nextStep,
    reportUrl: tier === "anonymous" ? `${apiBase}/scan` : `${apiBase}/history`,
    loginUrl: `${apiBase}/login?next=/scan`,
  };
}

async function getCachedVerdict(cacheKey) {
  const result = await chrome.storage.session.get(cacheKey);
  const entry = result[cacheKey];
  if (!entry) return null;
  if (Date.now() - entry.timestamp > CACHE_TTL_MS) {
    await chrome.storage.session.remove(cacheKey);
    return null;
  }
  return entry.data;
}

async function setCachedVerdict(cacheKey, data) {
  await chrome.storage.session.set({
    [cacheKey]: { timestamp: Date.now(), data },
  });
}

async function saveRecentScan(scanSummary) {
  const { recentScans = [] } = await chrome.storage.session.get("recentScans");
  const updated = [scanSummary, ...recentScans.filter((s) => s.id !== scanSummary.id)].slice(0, 10);
  await chrome.storage.session.set({ recentScans: updated });
}

// Only a number and a date, so the rating question waits until someone has
// used CatPhish for a while. See rate() in content/panel.js.
async function countScan() {
  const { usage = {} } = await chrome.storage.local.get("usage");
  if (usage.done) return;
  await chrome.storage.local.set({ usage: { ...usage, scans: (usage.scans || 0) + 1, since: usage.since || Date.now() } });
}

async function updateTabBadge(tabId, verdict, label) {
  if (!tabId) return;
  const cfg = BADGE_CONFIG[verdict] || { text: "", color: "#5A5A5A" };
  await chrome.action.setBadgeText({ tabId, text: cfg.text });
  await chrome.action.setBadgeBackgroundColor({ tabId, color: cfg.color });
  await chrome.action.setTitle({
    tabId,
    title: `CatPhish: ${label || VERDICT_LABELS[verdict] || "Scan finished"}`,
  });
}

function scanError(kind, message, extra = {}) {
  const err = new Error(message);
  err.kind = kind;
  Object.assign(err, extra);
  return err;
}

function hostname(value) {
  try { return new URL(value).hostname; } catch { return ""; }
}

async function callCatPhishScanApi(type, payload, apiBase, progress, signal) {
  const loginUrl = `${apiBase}/login?next=/scan`;
  const headers = { Accept: "application/x-ndjson", "X-CatPhish-Guest-AI": CatPhishPrivacy.marker };
  const token = await withAccount(headers);
  let body, path = "/api/scan";
  if (type === "SCAN_IMAGE") {
    if (typeof payload.image !== "string" || payload.image.length > 7000000 ||
        !/^data:image\/(png|jpeg|webp|gif);base64,/.test(payload.image)) {
      throw scanError("too_large", "Choose a PNG, JPEG, GIF or WebP up to 5 MB.");
    }
    const [prefix, encoded] = payload.image.split(",");
    const bytes = Uint8Array.from(atob(encoded), char => char.charCodeAt(0));
    if (bytes.length > 5242880) throw scanError("too_large", "Choose a screenshot up to 5 MB.");
    body = new FormData();
    body.append("file", new Blob([bytes], { type: prefix.slice(5, -7) }), "screenshot");
    path += "/image";
  } else {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(buildScanRequest(type, payload));
  }
  let response;
  try {
    response = await fetch(apiBase + path, {
      method: "POST", credentials: await cookieMode(), redirect: "error", cache: "no-store",
      headers, body, signal,
    });
  } catch {
    throw scanError("offline", "Couldn't reach CatPhish. Check your connection and try again.");
  }

  if (!response.ok) {
    let errBody = null;
    let detail = "CatPhish couldn't finish this check. Try again in a moment.";
    try {
      errBody = await response.json();
      // A crash only says "Internal Server Error", which helps nobody.
      if (typeof errBody?.detail === "string" && response.status !== 500) detail = errBody.detail;
      else if (typeof errBody?.detail?.message === "string") detail = errBody.detail.message;
    } catch {
      /* ignore non-JSON error bodies */
    }
    const refreshAt =
      typeof errBody?.detail?.refresh_at === "string" ? errBody.detail.refresh_at : null;
    // These replies mean the server no longer knows the extension's sign-in.
    if (token && (response.status === 401 || (response.status === 429 && errBody?.detail?.needs_auth))) {
      await forgetAccount(token);
    }
    if (response.status === 401) {
      throw scanError("auth", "Sign in to CatPhish to scan", { needsAuth: true, loginUrl });
    }
    if (response.status === 429 && errBody?.detail?.needs_auth) {
      throw scanError("guest_limit", detail, { needsAuth: true, loginUrl, refreshAt });
    }
    if (response.status === 429) {
      // In our own words: a server's text could name how many scans there are.
      if (refreshAt) throw scanError("rate_limit", "You've used today's scans.", { refreshAt });
      throw scanError("busy", detail);
    }
    if (response.status === 503) throw scanError("busy", detail);
    if (response.status === 413) throw scanError("too_large", detail);
    if (response.status === 400) throw scanError("empty", detail);
    throw scanError("server", detail);
  }

  const shots = [];
  let report;
  if (response.headers.get("content-type")?.includes("application/x-ndjson")) {
    let completed = 0;
    for await (const { type: step, data } of events(response)) {
      if (step === "scan_complete") report = data;
      if (step === "parse_started") progress("Reading the message");
      if (step === "urls_extracted") progress(`${data.count} ${data.count === 1 ? "link" : "links"} found · Checking for warning signs`);
      if (step === "reputation_check_started") progress("Checking the sender and the scam lists");
      if (step === "sandbox_starting") progress(`Opening ${data.url_count} of ${data.total_links} ${data.total_links === 1 ? "link" : "links"} in a separate browser`);
      if (step === "sandbox_url_result") {
        if (shots.length < 5) shots.push(data.screenshot);
        completed++;
        progress(`Link ${completed} ${data.loaded ? "opened" : "could not be opened"} in a separate browser`);
      }
      if (step === "ai_started") progress(data.enabled ? "Reviewing the evidence" : "Preparing the automated result");
    }
    if (!report) throw scanError("server", "Scan interrupted. Try again.");
    if (/^\d{4}-\d{2}-\d{2}$/.test(report.guest_ai_day)) {
      await fetch(apiBase + "/api/guest-ai-cookie", {
        method: "POST", headers: { "X-Guest-AI-Day": report.guest_ai_day },
        credentials: await cookieMode(), redirect: "error", signal,
      }).catch(() => {}); // A failed acknowledgement must not discard a verdict.
    }
  } else {
    // An older server may return a single result. Never resubmit a scan.
    report = await response.json();
  }
  const result = normalizeCaseResponse(report, apiBase, shots);
  // The server no longer knows this sign-in (signed out or expired): forget it.
  if (token && result.tier === "anonymous") await forgetAccount(token);
  if (report.investigation && result.tier === "signed_in") result.case = report.investigation;
  return result;
}

async function* events(response) {
  const stream = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  while (true) {
    const { value, done } = await stream.read();
    if (done) break;
    buffer += value;
    if (buffer.length > 8 * 1024 * 1024) throw scanError("server", "Scan response was too large.");
    const lines = buffer.split("\n");
    buffer = lines.pop();
    for (const line of lines) {
      if (!line) continue;
      const event = JSON.parse(line);
      if (event.type === "error" || event.type === "quota") {
        throw scanError("server", cleanText(event.message) || "Check interrupted.");
      }
      yield event;
    }
  }
  if (buffer.trim()) throw scanError("server", "Check interrupted. Try again.");
}

async function investigate(ticket, progress, signal) {
  if (!ticket?.evidence) throw scanError("server", "Scan this message again first.");
  const headers = { "Content-Type": "application/json", "X-CatPhish-Client": "extension-v2" };
  const token = await withAccount(headers);
  const response = await fetch(DEFAULT_API_BASE + "/api/investigate", {
    method: "POST", credentials: await cookieMode(), redirect: "error", cache: "no-store",
    headers, body: JSON.stringify({ case: ticket }), signal,
  });
  if (!response.ok) {
    if (token && response.status === 401) await forgetAccount(token);
    const problem = await response.json().catch(() => ({}));
    throw scanError("server", cleanText(problem.detail?.message || problem.detail) ||
      "Investigation unavailable. Check your sign-in and try again.");
  }
  const steps = [], captures = [];
  let result;
  for await (const { type, step, data } of events(response)) {
    if (type === "investigation_started") progress("Taking a closer look");
    if (type === "investigation_capture" && captures.length < 5 && jpeg(data?.screenshot)) {
      captures.push({ domain: cleanText(data.landed_on, 255) || "Selected link",
        status: data.blocked ? "Challenge page" : "Deep review", jpeg: data.screenshot });
    }
    if (type === "investigation_step" && steps.length < 8) {
      const tool = { trace_redirects: "Redirects", open_in_sandbox: "Separate browser", domain_age: "Domain age" };
      const description = `${tool[step.tool] || "Check"} · ${cleanText(step.outcome, 180)}`;
      steps.push(description);
      progress(description);
    }
    if (type === "investigation_complete") {
      result = normalizeCaseResponse({ ...JSON.parse(ticket.evidence), ...data, tier: "signed_in",
        ai_opinion: { summary: data.summary, actions: data.actions } }, DEFAULT_API_BASE);
    }
  }
  if (!result) throw scanError("server", "Investigation interrupted.");
  return { ...result, steps, captures, deep: true };
}

// Never put a case, destination, image, or investigation transcript in storage.
// A check's detail can name a website from the message, so only its name and
// how it ended are kept.
function forCache(data) {
  const keys = ["id", "tier", "verdict", "checksOnly", "label", "advice", "score", "coverage",
    "verify", "plan", "loginUrl", "reportUrl", "deep"];
  return { ...Object.fromEntries(keys.map(k => [k, data[k]])),
    checks: data.checks.map(({ name, status }) => ({ name, status, detail: "" })), cached: true };
}

// "Was this right?" The answer and the case number, never message content.
async function sendAnswer({ id, answer, rating, correctLabel }) {
  const failed = { ok: false, error: "Could not send your answer. Try again." };
  if (!await CatPhishPrivacy.granted()) return failed;
  const headers = { "Content-Type": "application/json" };
  await withAccount(headers);
  const response = await fetch(DEFAULT_API_BASE + "/api/feedback", {
    method: "POST", credentials: await cookieMode(), redirect: "error", cache: "no-store",
    headers,
    body: JSON.stringify({ case_id: cleanText(id, 64), verdict: cleanText(answer?.verdict, 20),
      outcome: cleanText(answer?.outcome, 20), kind: answer?.kind === "sms" ? "sms" : "email",
      rating: cleanText(rating, 10), correct_label: cleanText(correctLabel, 10) }),
  });
  if (response.ok) return { ok: true };
  return response.status === 429
    ? { ok: false, error: "That's all the answers we can take today. Thanks for helping." } : failed;
}

// Once, on a new install. Never on an update or a browser start.
chrome.runtime.onInstalled.addListener(({ reason }) => {
  if (reason === "install") chrome.tabs.create({ url: chrome.runtime.getURL("welcome/welcome.html") });
  syncGuard();
});

// --- The opt-in "paste this command" page guard ---------------------------
// Off by default. While it is on, small scripts watch every page for the
// page itself putting a command on the clipboard. It all runs on the device:
// nothing here talks to the CatPhish server.

let guardSync = Promise.resolve();
function syncGuard() {
  guardSync = guardSync.then(syncGuardNow, syncGuardNow).catch(() => {});
  return guardSync;
}

async function syncGuardNow() {
  const stored = await chrome.storage.local.get(CatPhishGuard.key);
  const allowed = await chrome.permissions.contains(CatPhishGuard.permissions).catch(() => false);
  // Without its permission the scripting API isn't there, and nothing can run.
  if (!chrome.scripting) return;
  const have = (await chrome.scripting.getRegisteredContentScripts({ ids: CatPhishGuard.ids }).catch(() => []))
    .map(script => script.id);
  if (stored[CatPhishGuard.key] !== true || !allowed) {
    if (have.length) await chrome.scripting.unregisterContentScripts({ ids: have });
    return;
  }
  if (have.length === CatPhishGuard.ids.length) return;
  if (have.length) await chrome.scripting.unregisterContentScripts({ ids: have });
  try {
    await chrome.scripting.registerContentScripts(CatPhishGuard.scripts);
  } catch {
    // An older browser without about:blank matching still gets the rest.
    await chrome.scripting.registerContentScripts(
      CatPhishGuard.scripts.map(({ matchOriginAsFallback, ...script }) => script));
  }
}

chrome.runtime.onStartup.addListener(syncGuard);
chrome.permissions.onAdded.addListener(syncGuard);
chrome.permissions.onRemoved.addListener(async () => {
  // Access taken away in the browser's settings turns the setting off.
  if (!await chrome.permissions.contains(CatPhishGuard.permissions).catch(() => false)) {
    await chrome.storage.local.set({ [CatPhishGuard.key]: false }).catch(() => {});
  }
  syncGuard();
});

// Messages from the guard scripts. Only the page's own tab is ever touched.
async function guardMessage(message, sender) {
  const tab = sender.tab?.id;
  if (sender.id !== chrome.runtime.id || typeof tab !== "number") return;
  if (message.type === "CLICKFIX_COPIED" && typeof message.copied === "string") {
    // A frame copied a command: its top frame checks for the steps. A tab's
    // top frame copied one: the tab that opened it (a popup's opener) checks.
    const to = sender.frameId !== 0 ? tab : sender.tab.openerTabId;
    if (typeof to !== "number" || to === tab && sender.frameId === 0) return;
    const text = value => typeof value === "string" ? value.slice(0, 2400000) : "";
    await chrome.tabs.sendMessage(to, {
      type: "CLICKFIX_CHECK",
      copied: message.copied.slice(0, 200001),
      frameText: text(message.frameText),
      frameShown: text(message.frameShown),
    }, { frameId: 0 });
  } else if (message.type === "CLICKFIX_WARN" && sender.frameId === 0) {
    // The warning is CatPhish's own page, so the site can't hide or read it.
    const url = new URL(sender.url);
    if (!/^https?:$/.test(url.protocol)) return;
    const { clickfixTrusted = [] } = await chrome.storage.local.get("clickfixTrusted");
    if (Array.isArray(clickfixTrusted) && clickfixTrusted.includes(url.hostname)) return;
    const page = new URL(chrome.runtime.getURL("warning/warning.html"));
    page.searchParams.set("from", url.href);
    await chrome.tabs.update(tab, { url: page.href }).catch(() => {});
    // A page can hold the tab with a "Leave site?" dialog. If the tab hasn't
    // moved within a second, show the warning in a new tab next to it.
    await new Promise(done => setTimeout(done, 1000));
    const now = await chrome.tabs.get(tab).catch(() => null);
    if (!now || (now.url || "").startsWith(page.origin) || (now.pendingUrl || "").startsWith(page.origin)) return;
    page.searchParams.set("tab", String(tab));
    await chrome.tabs.create({ url: page.href, index: now.index + 1, windowId: now.windowId, openerTabId: tab });
  }
}


// --- Signing in from the extension -----------------------------------------
// Sign-in opens catphishai.com in a tab next to the one it came from. When the
// website is done, a tab lands on /auth/extension/done with a one-time code
// after the #: the sign-in tab, or the tab an email sign-in link opened. The
// extension swaps the code, with a secret that never left it, for its own
// session, closes those tabs, returns to the email and tells the card to scan
// again. The session is kept here, so being signed in doesn't
// depend on the browser sharing the website's cookie with the extension.

const SIGNIN_KEY = "signin";
// As long as an email sign-in link works.
const SIGNIN_MS = 15 * 60 * 1000;
const TOKEN = /^[A-Za-z0-9_-]{20,128}$/;

function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function account() {
  const { account: saved } = await chrome.storage.local.get("account");
  return typeof saved?.token === "string" && TOKEN.test(saved.token) ? saved.token : "";
}

// After signing out of the extension, its requests carry no website cookie
// until the next sign-in, so scans stop counting for the account.
async function cookieMode() {
  const { signedOut } = await chrome.storage.local.get("signedOut").catch(() => ({}));
  return signedOut === true ? "omit" : "include";
}

// Adds the extension's session to a request's headers. Returns it, or "".
async function withAccount(headers) {
  const token = await account().catch(() => "");
  if (token) headers.Authorization = `Bearer ${token}`;
  return token;
}

async function forgetAccount(token) {
  if (await account() === token) await chrome.storage.local.remove("account");
}

// The sign-in waiting to finish, or null. One that ran out of time is dropped.
async function waitingSignIn() {
  const { [SIGNIN_KEY]: open } = await chrome.storage.session.get(SIGNIN_KEY).catch(() => ({}));
  if (!open) return null;
  if (!(Date.now() - open.at < SIGNIN_MS)) {
    await chrome.storage.session.remove(SIGNIN_KEY).catch(() => {});
    return null;
  }
  return open;
}

async function focusTab(tabId, windowId) {
  await chrome.tabs.update(tabId, { active: true }).catch(() => {});
  await chrome.windows.update(windowId, { focused: true }).catch(() => {});
}

async function startSignIn(sender, via) {
  const from = sender.tab?.id >= 0 ? sender.tab
    : (await chrome.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []))[0];
  const back = from ? { tabId: from.id, windowId: from.windowId } : null;
  const before = await account().catch(() => "");
  // A second click while the sign-in tab is still open goes back to that tab.
  const open = await waitingSignIn();
  const openTab = open ? await chrome.tabs.get(open.tabId).catch(() => null) : null;
  if (openTab) {
    // In turn with finishing a sign-in, so a finished one isn't written back.
    const kept = await inSignInQueue(async () => {
      const still = await waitingSignIn();
      if (still?.verifier !== open.verifier) return false;
      await chrome.storage.session.set({ [SIGNIN_KEY]: { ...still, from: back || still.from } });
      return true;
    }).catch(() => false);
    if (kept) {
      await focusTab(openTab.id, openTab.windowId);
      return;
    }
  }
  // It finished while this click was handled: the card clicked scans again.
  if (open) {
    const now = await account().catch(() => "");
    if (now && now !== before) {
      if (back) chrome.tabs.sendMessage(back.tabId, { type: "CATPHISH_SIGNED_IN" }).catch(() => {});
      return;
    }
  }
  // A website from before this sign-in existed gets its usual sign-in page.
  const ready = await fetch(DEFAULT_API_BASE + "/auth/extension/done", {
    credentials: "omit", redirect: "error", cache: "no-store",
  }).then(r => r.ok, () => false);
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = base64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const query = new URLSearchParams({ challenge });
  if (via === "google" || via === "microsoft") query.set("via", via);
  const url = ready ? `${DEFAULT_API_BASE}/auth/extension?${query}` : `${DEFAULT_API_BASE}/login?next=/scan`;
  const place = from ? { windowId: from.windowId, index: from.index + 1, openerTabId: from.id } : {};
  const tab = await chrome.tabs.create({ url, ...place });
  if (!ready) return;
  await chrome.storage.session.set({ [SIGNIN_KEY]: { tabId: tab.id, verifier, from: back, at: Date.now() } });
  // Someone already signed in on the website can be done before this line.
  const now = await chrome.tabs.get(tab.id).catch(() => null);
  if (now) watchSignIn(tab.id, now.url || now.pendingUrl);
}

// A double click opens one sign-in tab, not two.
let signingIn = null;
function signInOnce(sender, via) {
  signingIn ||= startSignIn(sender, via).finally(() => { signingIn = null; });
  return signingIn;
}

// Sign-in steps run one at a time.
let signinQueue = Promise.resolve();
function inSignInQueue(job) {
  const run = signinQueue.then(job);
  signinQueue = run.catch(() => {});
  return run;
}

function watchSignIn(tabId, url) {
  return inSignInQueue(() => finishSignIn(tabId, url)).catch(() => {});
}

async function finishSignIn(tabId, url) {
  const done = DEFAULT_API_BASE + "/auth/extension/done#";
  if (typeof url !== "string" || !url.startsWith(done)) return;
  const open = await waitingSignIn();
  if (!open) return;
  // A code that isn't for this sign-in leaves it waiting.
  const code = url.slice(done.length);
  if (!/^[A-Za-z0-9_-]{20,64}$/.test(code)) return;
  const response = await fetch(DEFAULT_API_BASE + "/api/extension/session", {
    method: "POST", credentials: "omit", redirect: "error", cache: "no-store",
    signal: AbortSignal.timeout(10000),
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code, verifier: open.verifier }),
  }).catch(() => null);
  const token = response?.ok ? (await response.json().catch(() => ({}))).token : "";
  if (typeof token !== "string" || !TOKEN.test(token)) return;
  await chrome.storage.session.remove(SIGNIN_KEY);
  await chrome.storage.local.set({ account: { token } });
  await chrome.storage.local.remove("signedOut");
  // The sign-in tab is closed only while it still shows CatPhish.
  const signinTab = open.tabId !== tabId ? await chrome.tabs.get(open.tabId).catch(() => null) : null;
  await chrome.tabs.remove(tabId).catch(() => {});
  const stillOurs = signinTab?.url?.startsWith(DEFAULT_API_BASE + "/");
  if (stillOurs) await chrome.tabs.remove(signinTab.id).catch(() => {});
  if (open.from) {
    await focusTab(open.from.tabId, open.from.windowId);
    chrome.tabs.sendMessage(open.from.tabId, { type: "CATPHISH_SIGNED_IN" }).catch(() => {});
  }
  // The toolbar popup and the welcome page.
  chrome.runtime.sendMessage({ type: "CATPHISH_SIGNED_IN" }).catch(() => {});
}

async function signOut() {
  const token = await account();
  // The server ends the session first, so "signed out" is true when shown.
  // Only the extension's session. The website's own sign-in is left alone.
  if (token) {
    await fetch(DEFAULT_API_BASE + "/api/logout", {
      method: "POST", credentials: "omit", redirect: "error", cache: "no-store",
      headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(8000),
    }).catch(() => {});
  }
  await chrome.storage.local.set({ signedOut: true });
  await chrome.storage.local.remove("account");
}

chrome.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (change.url || change.status === "complete") watchSignIn(tabId, change.url || tab?.url);
});

const active = new Set();
let consentEpoch = 0;
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes[CatPhishGuard.key]) syncGuard();
  if (area === "local" && changes.scanConsent && changes.scanConsent.newValue !== CatPhishPrivacy.version) {
    consentEpoch++;
    for (const controller of active) controller.abort();
    chrome.storage.session.clear().catch(() => {});
  }
});

function cacheName(key) {
  return typeof key === "string" && key && key.length < 1024 ? `v2:${DEFAULT_API_BASE}:${key}` : null;
}

// The text of every frame in the guarded tab but the top one, for its guard to
// judge with its own: the steps can sit in a frame. Read on this device only.
async function frameTexts(sender) {
  const tab = sender.tab?.id;
  if (sender.id !== chrome.runtime.id || typeof tab !== "number" || sender.frameId !== 0 || !chrome.scripting) return [];
  const results = await chrome.scripting.executeScript({
    target: { tabId: tab, allFrames: true },
    func: () => {
      const root = document.body || document.documentElement;
      return root ? String(root.innerText ?? root.textContent ?? "").slice(0, 600000) : "";
    },
  });
  return results.filter(result => result.frameId !== 0 && typeof result.result === "string")
    .slice(0, 20).map(result => result.result);
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (message?.type === "CLICKFIX_FRAMES") {
    frameTexts(sender).then(reply, () => reply([]));
    return true;
  }
  if (message?.type === "CLICKFIX_COPIED" || message?.type === "CLICKFIX_WARN") {
    guardMessage(message, sender).catch(() => {});
    return;
  }
  if (message?.type === "SIGN_IN" && sender.id === chrome.runtime.id) {
    signInOnce(sender, message.via).then(() => reply({ ok: true }), () => reply({ ok: false }));
    return true;
  }
  // Only the extension's own pages can sign out, never a mail page.
  if (message?.type === "SIGN_OUT" && sender.id === chrome.runtime.id &&
      String(sender.url || "").startsWith(chrome.runtime.getURL(""))) {
    signOut().then(() => reply({ ok: true }), () => reply({ ok: false }));
    return true;
  }
  if (message?.type === "FEEDBACK") {
    sendAnswer(message).then(reply, () => reply({ ok: false, error: "Couldn't reach CatPhish. Try again." }));
    return true;
  }
  if (message?.type !== "GET_CACHED_VERDICT") {
    reply({ ok: false, kind: "consent", error: "Reload this tab before scanning." });
    return;
  }
  const key = cacheName(message.cacheKey);
  const epoch = consentEpoch;
  (async () => {
    const data = key && await CatPhishPrivacy.granted() ? await getCachedVerdict(key) : null;
    reply({ ok: true, data: epoch === consentEpoch ? data : null });
  })().catch(() => reply({ ok: true, data: null }));
  return true;
});

// One job per port. Closing a popup or leaving a message releases the request.
chrome.runtime.onConnect.addListener(port => {
  if (port.name !== "catphish-v2" || port.sender?.id !== chrome.runtime.id) return port.disconnect();
  const controller = new AbortController();
  const epoch = consentEpoch;
  const signal = controller.signal;
  const progress = status => { if (!signal.aborted) port.postMessage({ status }); };
  port.onDisconnect.addListener(() => controller.abort());
  async function start(message) {
    port.onMessage.removeListener(start);
    const timeout = setTimeout(() => controller.abort(), 210000);
    // Firefox suspends an idle event page after 30 s, and a message arriving
    // on a port doesn't count as activity there. An extension API call does,
    // in Firefox and in Chrome, so a long scan keeps its background alive.
    const keepAlive = setInterval(() => chrome.runtime.getPlatformInfo().catch(() => {}), 10000);
    const check = async () => {
      if (!await CatPhishPrivacy.granted() || epoch !== consentEpoch || signal.aborted) {
        throw scanError("consent", "Scan permission is no longer active.");
      }
    };
    active.add(controller);
    try {
      await check();
      const { type, payload, cacheKey } = message;
      const key = cacheName(cacheKey);
      if (!["INVESTIGATE", "SCAN_TEXT", "SCAN_IMAGE", "SCAN_EMAIL"].includes(type)) {
        throw scanError("server", "Unsupported request.");
      }
      const data = type === "INVESTIGATE"
        ? await investigate(message.case, progress, signal)
        : await callCatPhishScanApi(type, payload, DEFAULT_API_BASE, progress, signal);
      await check();
      try {
        if (key) await setCachedVerdict(key, forCache(data));
        await saveRecentScan({
          id: data.id, label: key ? (cacheKey.startsWith("outlook:") ? "Outlook message" : "Gmail message")
            : type === "SCAN_IMAGE" ? "Screenshot" : "Message",
          verdict: data.verdict, answer: data.label, checksOnly: Boolean(data.checksOnly), scannedAt: Date.now(),
        });
        if (key && port.sender.tab?.id) await updateTabBadge(port.sender.tab.id, data.verdict,
          data.reason ? `${data.label}. ${data.reason}` : data.label);
      } catch { /* A full session cache must not discard the live scan. */ }
      if (type !== "INVESTIGATE") await countScan().catch(() => {});
      await check();
      port.postMessage({ ok: true, data });
    } catch (err) {
      if (epoch !== consentEpoch) await chrome.storage.session.clear().catch(() => {});
      try {
        port.postMessage({
          ok: false, kind: err.kind || "server",
          error: err.kind ? err.message : "The scan was interrupted. Try again.",
          needsAuth: Boolean(err.needsAuth), loginUrl: DEFAULT_API_BASE + "/login?next=/scan",
          refreshAt: err.refreshAt || null,
        });
      } catch { /* The requesting tab closed. */ }
    } finally {
      active.delete(controller);
      clearTimeout(timeout);
      clearInterval(keepAlive);
      controller.abort();
    }
  }
  port.onMessage.addListener(start);
});

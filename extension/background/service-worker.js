// CatPhish Manifest V3 Background Service Worker
import "../content/privacy.js";

// The app server itself, not catphish.web.app: that address only redirects
// here, and a redirect turns the scan's POST into a GET, which is a 405.
const DEFAULT_API_BASE = "https://catphishai.com";
// Verdicts are cached per email message for the browser session, so reopening
// a message shows its colour at once. chrome.storage.session is cleared when
// the browser closes; the TTL only bounds a very long-running session.
const CACHE_TTL_MS = 12 * 60 * 60 * 1000;
const SEVERITY_RANK = { bad: 0, warn: 1, info: 2, ok: 3 };

// The toolbar badge fits about four characters, so it carries a symbol and
// the full label goes in the tooltip. The lowest band gets a neutral dash,
// not a tick or "OK": no automated check can promise a message is safe.
const BADGE_CONFIG = {
  clean: { text: "–", color: "#64748B" },
  suspicious: { text: "?", color: "#F59E0B" },
  malicious: { text: "!", color: "#EF4444" },
};

// Same strings as threadline/playbooks.py VERDICT_LABELS. The server sends
// verdict_label with every result; these cover a missing one.
const VERDICT_LABELS = {
  malicious: "High risk — do not interact",
  suspicious: "Looks unusual — verify another way",
  clean: "No strong signals found",
};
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

function buildScanRequest(type, payload) {
  if (type === "SCAN_EMAIL") {
    const hasHeaders = Boolean(payload.sender || payload.replyTo || payload.subject);
    const lines = [];
    if (hasHeaders) {
      if (payload.sender) lines.push(`From: ${payload.sender}`);
      if (payload.replyTo) lines.push(`Reply-To: ${payload.replyTo}`);
      if (payload.subject) lines.push(`Subject: ${payload.subject}`);
      lines.push("");
    }
    const body = String(payload.bodySnippet || "").trim();
    if (body) lines.push(body);
    const links = Array.isArray(payload.links)
      ? payload.links.filter((u) => typeof u === "string" && /^https?:\/\//i.test(u) && !body.includes(u))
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

function normalizeCaseResponse(caseData, apiBase) {
  const verdict = normalizeVerdict(caseData?.verdict);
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
  const hasAiSummary = tier === "signed_in" && !declined && !caseData.ai_skipped && Boolean(summary);
  const aiStatus = declined ? "declined"
    : hasAiSummary ? "complete"
    : caseData.ai_skipped ? "skipped"
    : "no result returned";
  const sandboxStatus = sandbox.length === 1
    ? opened ? "selected link loaded for inspection" : "selected link could not be inspected"
    : sandbox.length ? `${opened} of ${sandbox.length} selected links loaded for inspection`
    : linkCount === 0 ? "no links found" : "no results returned";
  const found = linkCount ? `${linkCount} ${linkCount === 1 ? "link" : "links"} found. ` : "";
  const coverage = tier === "anonymous"
    ? `Guest scan · ${found}No links opened in the sandbox. AI analysis did not run.`
    : `${found}Sandbox: ${sandboxStatus}. AI analysis: ${aiStatus}.`;
  const limited = tier === "anonymous" || !hasAiSummary || linkCount === null ||
    opened < linkCount || opened < sandbox.length;
  const plan = normalizePlan(caseData?.action_plan);
  return {
    id: String(caseData?.case_id || Date.now()),
    tier,
    verdict,
    label: cleanText(caseData?.verdict_label, 80) || VERDICT_LABELS[verdict],
    verify: cleanText(caseData?.verification_step) || plan?.verify || GENERIC_VERIFY,
    plan,
    score,
    summary,
    coverage,
    limited,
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

async function updateTabBadge(tabId, verdict, label) {
  if (!tabId) return;
  const cfg = BADGE_CONFIG[verdict] || { text: "", color: "#E07B24" };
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

async function callCatPhishScanApi(type, payload, apiBase) {
  const scanReq = buildScanRequest(type, payload);
  const loginUrl = `${apiBase}/login?next=/scan`;
  let response;
  try {
    response = await fetch(`${apiBase}/api/scan`, {
      method: "POST",
      credentials: "include",
      redirect: "error",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(scanReq),
    });
  } catch {
    // fetch only rejects when no response came back at all.
    throw scanError(
      "offline",
      "Couldn't reach CatPhish. Check your connection and try again."
    );
  }

  if (!response.ok) {
    let errBody = null;
    let detail = `CatPhish API error (${response.status})`;
    try {
      errBody = await response.json();
      if (typeof errBody?.detail === "string") detail = errBody.detail;
      else if (typeof errBody?.detail?.message === "string") detail = errBody.detail.message;
    } catch {
      /* ignore non-JSON error bodies */
    }
    const refreshAt =
      typeof errBody?.detail?.refresh_at === "string" ? errBody.detail.refresh_at : null;
    if (response.status === 401) {
      throw scanError("auth", "Sign in to CatPhish to scan", { needsAuth: true, loginUrl });
    }
    if (response.status === 429 && errBody?.detail?.needs_auth) {
      throw scanError("guest_limit", detail, { needsAuth: true, loginUrl, refreshAt });
    }
    if (response.status === 429) {
      throw scanError(refreshAt ? "rate_limit" : "busy", detail, { refreshAt });
    }
    if (response.status === 503) throw scanError("busy", detail);
    if (response.status === 413) throw scanError("too_large", detail);
    if (response.status === 400) throw scanError("empty", detail);
    throw scanError("server", detail);
  }

  const caseData = await response.json();
  return normalizeCaseResponse(caseData, apiBase);
}

// Discard responses from requests that were in transit during withdrawal,
// even if someone grants fresh consent before the response arrives.
let consentEpoch = 0;
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.scanConsent && changes.scanConsent.newValue !== CatPhishPrivacy.version) {
    consentEpoch++;
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // A local lookup only: answers "was this email message scanned earlier in
  // this browser session?" so the badge can show its colour at once. It never
  // touches the network.
  if (message?.type === "GET_CACHED_VERDICT") {
    (async () => {
      try {
        if (!await CatPhishPrivacy.granted()) return sendResponse({ ok: true, data: null });
        const apiBase = DEFAULT_API_BASE;
        const key = typeof message.cacheKey === "string" && message.cacheKey ? message.cacheKey : null;
        const data = key ? await getCachedVerdict(`scan:${apiBase}:${key}`) : null;
        sendResponse({ ok: true, data });
      } catch {
        sendResponse({ ok: true, data: null });
      }
    })();
    return true;
  }

  if (message?.type === "SCAN_EMAIL" || message?.type === "SCAN_TEXT") {
    (async () => {
      const apiBase = DEFAULT_API_BASE;
      try {
        const epoch = consentEpoch;
        // Both entry points ask before reading the message. Enforce consent
        // independently here, including after a scan finishes in another tab.
        if (!await CatPhishPrivacy.granted()) throw scanError("consent", "Consent required. Please scan again.");
        const cacheKey = message.cacheKey ? `scan:${apiBase}:${message.cacheKey}` : null;
        let data = cacheKey && !message.force ? await getCachedVerdict(cacheKey) : null;

        if (epoch !== consentEpoch) throw scanError("consent", "Scan consent withdrawn.");
        if (!data) {
          data = await callCatPhishScanApi(message.type, message.payload || {}, apiBase);
          if (!await CatPhishPrivacy.granted() || epoch !== consentEpoch) {
            throw scanError("consent", "Scan consent withdrawn.");
          }
          if (cacheKey) await setCachedVerdict(cacheKey, data);
        }

        await saveRecentScan({
          id: data.id || String(Date.now()),
          label: message.type === "SCAN_EMAIL" ? `${message.provider || "Email"} message` : "Pasted text",
          limited: data.limited,
          verdict: data.verdict,
          scannedAt: Date.now(),
        });

        if (sender.tab?.id) {
          await updateTabBadge(sender.tab.id, data.verdict, data.label);
        }

        sendResponse({ ok: true, data });
      } catch (err) {
        sendResponse({
          ok: false,
          kind: err.kind || "server",
          error: err.message || "Scan failed",
          needsAuth: Boolean(err.needsAuth),
          loginUrl: err.loginUrl || `${apiBase}/login?next=/scan`,
          refreshAt: err.refreshAt || null,
        });
      }
    })();

    return true;
  }
});

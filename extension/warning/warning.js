// The full-page warning of the opt-in "paste this command" guard. It is
// CatPhish's own page, so the site that set it off can't hide or change it.
// Nothing here leaves the device.

const from = (() => {
  try {
    const url = new URL(new URLSearchParams(location.search).get("from") || "");
    return /^https?:$/.test(url.protocol) ? url : null;
  } catch {
    return null;
  }
})();

// Set when the page held its own tab with a "Leave site?" dialog and this
// warning opened in a new tab next to it.
const held = (() => {
  const value = new URLSearchParams(location.search).get("tab");
  const id = /^\d+$/.test(value || "") ? Number(value) : NaN;
  return Number.isSafeInteger(id) ? id : null;
})();

const leave = document.getElementById("leave");
const back = document.getElementById("back");
const trust = document.getElementById("trust");

if (from) {
  const site = document.getElementById("site");
  site.textContent = `The page was on ${from.hostname}`;
  site.hidden = back.hidden = trust.hidden = false;
}

async function closeThis() {
  const tab = await chrome.tabs.getCurrent();
  await chrome.tabs.remove(tab.id);
}

// In a new tab, going back means showing the page's own tab again.
async function backToPage() {
  if (held === null) return location.replace(from.href);
  await chrome.tabs.update(held, { active: true }).catch(() => {});
  await closeThis();
}

leave.addEventListener("click", async () => {
  try {
    // Not awaited: if the page asks "Leave site?" and the person picks Stay,
    // that answer never comes back, and this warning should still close.
    if (held !== null) chrome.tabs.remove(held).catch(() => {});
    await closeThis();
  } catch {
    location.replace("about:blank");
  }
});

// Back to the page without trusting it: it is checked again if it copies again.
back.addEventListener("click", () => backToPage());

trust.addEventListener("click", async () => {
  try {
    const { clickfixTrusted = [] } = await chrome.storage.local.get("clickfixTrusted");
    const list = Array.isArray(clickfixTrusted) ? clickfixTrusted.filter(host => host !== from.hostname) : [];
    await chrome.storage.local.set({ clickfixTrusted: [...list, from.hostname].slice(-500) });
  } finally {
    await backToPage();
  }
});

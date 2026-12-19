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

const leave = document.getElementById("leave");
const back = document.getElementById("back");
const trust = document.getElementById("trust");

if (from) {
  const site = document.getElementById("site");
  site.textContent = `The page was on ${from.hostname}`;
  site.hidden = back.hidden = trust.hidden = false;
}

leave.addEventListener("click", async () => {
  try {
    const tab = await chrome.tabs.getCurrent();
    await chrome.tabs.remove(tab.id);
  } catch {
    location.replace("about:blank");
  }
});

// Back to the page without trusting it: it is checked again if it copies again.
back.addEventListener("click", () => location.replace(from.href));

trust.addEventListener("click", async () => {
  try {
    const { clickfixTrusted = [] } = await chrome.storage.local.get("clickfixTrusted");
    const list = Array.isArray(clickfixTrusted) ? clickfixTrusted.filter(host => host !== from.hostname) : [];
    await chrome.storage.local.set({ clickfixTrusted: [...list, from.hostname].slice(-500) });
  } finally {
    location.replace(from.href);
  }
});

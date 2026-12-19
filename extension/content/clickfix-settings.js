// The opt-in "paste this command" page guard: what it asks for and what it
// runs. Shared by the toolbar popup, the warning page and the background
// worker. Off by default.
globalThis.CatPhishGuard = (() => {
  const sites = ["http://*/*", "https://*/*"];
  // Asked for only when someone turns the setting on. The install-time
  // permissions never change.
  const permissions = { permissions: ["scripting"], origins: sites };
  const common = { matches: sites, allFrames: true, matchOriginAsFallback: true, runAt: "document_start",
    persistAcrossSessions: true };
  const scripts = [
    { ...common, id: "catphish-clickfix-hook", js: ["content/clickfix-hook.js"], world: "MAIN" },
    { ...common, id: "catphish-clickfix-guard",
      js: ["content/clickfix-patterns.js", "content/clickfix-guard.js"] },
  ];
  const key = "clickfixGuard";
  const ids = scripts.map(script => script.id);

  // Turning it off removes the scripts and the scripting permission, so nothing
  // runs on pages. It never gives back the site access: Chrome then also drops
  // the extension's own access to the CatPhish server, and scans stop working.
  async function turnOff() {
    await chrome.storage.local.set({ [key]: false });
    await chrome.scripting?.unregisterContentScripts({ ids }).catch(() => {});
    await chrome.permissions.remove({ permissions: permissions.permissions }).catch(() => {});
  }

  return { key, permissions, scripts, ids, turnOff };
})();

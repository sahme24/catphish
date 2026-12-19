// The opt-in "paste this command" page guard: what it asks for and what it
// runs. Shared by the toolbar popup and the background worker. Off by default.
globalThis.CatPhishGuard = (() => {
  const sites = ["http://*/*", "https://*/*"];
  // Asked for only when someone turns the setting on, and given back when they
  // turn it off. The install-time permissions never change.
  const permissions = { permissions: ["scripting"], origins: sites };
  const common = { matches: sites, allFrames: true, matchOriginAsFallback: true, runAt: "document_start",
    persistAcrossSessions: true };
  const scripts = [
    { ...common, id: "catphish-clickfix-hook", js: ["content/clickfix-hook.js"], world: "MAIN" },
    { ...common, id: "catphish-clickfix-guard",
      js: ["content/clickfix-patterns.js", "content/clickfix-guard.js"] },
  ];
  return { key: "clickfixGuard", permissions, scripts, ids: scripts.map(script => script.id) };
})();

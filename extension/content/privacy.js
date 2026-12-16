// Shared by the toolbar, the isolated Gmail script and the service worker.
// Bump the version whenever a change requires renewed consent.
globalThis.CatPhishPrivacy = Object.freeze({
  version: 2,
  policy: "https://catphishai.com/privacy",
  disclosure: [
    "When you scan, CatPhish receives your pasted text, chosen screenshot, or the open email’s sender, Reply-To, subject, first 2,000 visible characters and up to 25 links. Remove sensitive information first.",
    "Threat services may receive links, domains and IPs. Signed-in scans and your first eligible guest scan can visit links in an isolated browser, which may alert the sender. Anthropic can receive filtered text, domains and findings for AI review. Screenshots stay out of AI requests.",
    "Signed-in history includes the sender and subject. You can request a deeper investigation separately. This choice covers the inbox and toolbar. Withdraw consent in the toolbar at any time.",
  ],
  async granted() {
    const { scanConsent } = await chrome.storage.local.get("scanConsent");
    return scanConsent === this.version;
  },
  async accept() {
    await chrome.storage.local.set({ scanConsent: this.version });
  },
});

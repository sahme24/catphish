// Shared by the toolbar, the isolated Gmail script and the service worker.
// Bump the version whenever a change requires renewed consent.
globalThis.CatPhishPrivacy = Object.freeze({
  version: 1,
  policy: "https://catphish-22592.northcentralus.cloudapp.azure.com/privacy",
  disclosure: [
    "For each scan you request, CatPhish receives the text you paste or the message you have open in Gmail or Outlook: its sender, Reply-To, subject, first 2,000 visible characters and up to 25 links to check for phishing.",
    "Threat services may receive links, domains and IP addresses. Checking links can notify their owners. Signed-in scans may open links in a sandbox and send a redacted excerpt, domains and findings to Anthropic for AI analysis.",
    "CatPhish saves signed-in scan summaries, including sender and subject. This choice covers both scan buttons. You can withdraw consent in the toolbar popup.",
  ],
  async granted() {
    const { scanConsent } = await chrome.storage.local.get("scanConsent");
    return scanConsent === this.version;
  },
  async accept() {
    await chrome.storage.local.set({ scanConsent: this.version });
  },
});

// Shared by the toolbar, the isolated Gmail script and the service worker.
// Bump the version whenever a change requires renewed consent, and the marker
// with it: the marker tells the server which text the person agreed to, so a
// scan may only carry it once granted() is true for this version.
globalThis.CatPhishPrivacy = Object.freeze({
  version: 4,
  marker: "extension-v4",
  policy: "https://catphishai.com/privacy",
  disclosure: [
    "When you scan, CatPhish receives your pasted text, chosen screenshot, or the open email. From Gmail that is the whole email as Gmail stores it, headers included (addresses, dates and the mail servers it passed through), with the contents of attachments removed. Otherwise it is the sender, Reply-To, subject, first 2,000 visible characters and up to 25 links. We don’t keep the message. Remove sensitive information first.",
    "Every guest scan, not only the first each day, can send a filtered excerpt, domains, findings and notes about linked pages to Anthropic (Claude) for AI review, and open links in a separate browser on our server, which may alert the sender. Signed-in scans can do the same.",
    "Threat services may receive links, domains and IPs. Claude may get a screenshot’s text, never the image.",
    "Signed-in history includes the sender and subject. You can request a deeper investigation separately. This choice covers the inbox and toolbar. Withdraw consent in the toolbar at any time.",
  ],
  async granted() {
    const { scanConsent } = await chrome.storage.local.get("scanConsent");
    return scanConsent === this.version;
  },
  // Someone who agreed to an older text is told why they are asked again.
  async heading() {
    const { scanConsent } = await chrome.storage.local.get("scanConsent");
    return scanConsent ? "What a scan can send has changed" : "Before your first scan";
  },
  async accept() {
    await chrome.storage.local.set({ scanConsent: this.version });
  },
});

# Chrome Web Store submission

## Listing copy

**CatPhish AI: scam email checker**

Check an open Gmail or Outlook message, or pasted text, for signs of phishing with AI-assisted analysis. CatPhish is a free, not-for-profit, open-source project.

Open a message in Gmail or Outlook and click the CatPhish badge. You can also paste text or choose a screenshot in the toolbar. CatPhish checks only the messages you submit. You get one of three plain results: Likely scam, Can't confirm or Nothing found. Each one lists the main warning signs, which checks ran, what left your device and what to do next. You don't need an account.

Before your first scan, CatPhish asks for permission to send your chosen screenshot, pasted text or the open message’s sender, Reply-To, subject, first 2,000 visible characters and up to 25 links to its server. Threat intelligence services can receive selected links, domains and IP addresses. Withdraw consent in the toolbar popup at any time.

The first eligible guest scan each day, and 3 scans a day with a free account, can include AI and link checks. Scans after that get basic checks: 2 more a day without an account, and no daily limit on basic checks when signed in. Signed-in users can select Investigate deeper for an additional review. CatPhish may open selected links in a sandbox and send a filtered subject, a redacted excerpt, domains, findings and landing page observations to Anthropic for AI analysis. Visiting a link can alert its owner. Signed-in scans save a summary in your account history.

Follow the live scan and expand a destination to see a screenshot when available. Nothing found is not a guarantee that a message is safe. Verify unexpected requests through a separate channel.

[Privacy policy](https://catphishai.com/privacy)

## What's new in 1.7.0

- Three plain results: Likely scam, Can't confirm and Nothing found. The number moved into the details.
- Every result lists which checks ran, which were skipped and what left your device.
- Signed-in scans keep going with basic checks after the 3 daily AI scans.
- "Was this right?" lets you answer Yes, No or Not sure. It never sends your message.
- A welcome page opens once after install. Signing in is optional.
- No new permissions.

## Dashboard notes for the publisher

- **Single purpose:** Check a message or link the user selects for phishing and explain the result.
- **Support email:** `catphish.support@gmail.com` (public in the listing; also on the privacy page).
- **Support page:** [Private support and deletion requests](https://catphishai.com/privacy#contact). Sign in to send a request visible only to the CatPhish owner.
- **Category:** Privacy & Security.
- **Storage permission:** Saves the local consent version and session-only results so users can revisit a result without resending an email.
- **Mail access:** Places a badge on an open Gmail or Outlook message, reads its fields when the user requests a scan and checks the browser’s cache by message ID after consent.
- **CatPhish host access:** Sends the requested scan to the HTTPS API and allows the browser to include the CatPhish session for signed-in checks. Also sends the Yes, No or Not sure answer when the user chooses one.
- **Remote code:** All executable code ships in the ZIP. The API returns data.
- **Data use:** Review the dashboard categories against the deployed policy. Include personal communications, personally identifiable information, website content, authentication information for signed-in sessions and IP-related location data. Disclose the links and user-selected screenshots supplied for analysis. Mail message IDs stay in the browser. The "Was this right?" answer carries the case number and the result, never message content. Check any additional categories that apply to the actual deployment.
- **Images:** Use the 128×128 icon in `icons/`, the 440×280 small promo tile in `store-assets/promo-440x280.jpg`, and the 1280×800 `store-verdict.png` and `store-consent.png` from the [browser check](README.md#build-and-test). Both screenshots use a labelled demonstration inbox with synthetic data.
- **Reviewer instructions:** Open the toolbar, paste “Please check this message” and select **Scan a message**. Choose **Agree and scan** to run a guest check without a CatPhish account. To test in Gmail or Outlook, open a sample message and click the corner badge. Choose a screenshot in the toolbar or select **Investigate deeper** after a signed-in scan. Select **Withdraw consent** in the toolbar to reset the disclosure. Signed-in features use a CatPhish session from the same Chrome profile.

Before submission, verify the contact address and live policy, confirm the privacy certifications, test the packaged build in real Gmail and Outlook and review the selected countries and visibility. The ZIP, screenshots and this document are separate uploads or dashboard fields.

See Google’s [privacy practices guidance](https://developer.chrome.com/docs/webstore/cws-dashboard-privacy), [Limited Use policy](https://developer.chrome.com/docs/webstore/program-policies/limited-use) and [image requirements](https://developer.chrome.com/docs/webstore/images).

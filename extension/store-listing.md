# Chrome Web Store submission

## Listing copy

**CatPhish AI: scam email checker**

Check an open Gmail or Outlook message, or pasted text, for signs of phishing with AI-assisted analysis. CatPhish is a free, not-for-profit, open-source project.

Open a message in Gmail or Outlook and click the CatPhish badge. You can also paste text or choose a screenshot in the toolbar. CatPhish checks only the messages you submit. You get one of three plain results: Likely scam, Can't confirm or Nothing found. Each one lists the main warning signs, which checks ran, what left your device and what to do next. Nothing found means the AI review and every check that ran found no warning signs. It is not a guarantee. You don't need an account.

Before your first scan, CatPhish asks for permission to send your chosen screenshot, pasted text or the open message’s sender, Reply-To, subject, first 2,000 visible characters and up to 25 links to its server. Threat intelligence services can receive selected links, domains and IP addresses. If you agreed in an earlier version, CatPhish asks again before it sends anything, because every guest scan can now include AI and link checks. Withdraw consent in the toolbar popup at any time.

3 free AI scans a day without an account. 10 a day with a free account. After 10 AI scans, basic scans keep going with no daily limit. Basic scans have no AI review and open no links. Signed-in users can select Investigate deeper for an additional review. On an AI scan, CatPhish may open selected links in a separate browser on our server and send a filtered subject, a redacted excerpt, domains, findings and landing page observations to Anthropic (Claude) for AI analysis. Visiting a link can alert its owner. Signed-in scans save a summary in your account history.

Follow the live scan and expand a destination to see a screenshot when available. If the AI review didn't run, a message with no warning signs says Can't confirm. Verify unexpected requests through a separate channel.

Why 10 AI scans a day? I'm a university student building CatPhish with no sponsors or funding. I've put in over US$600 of my own money so far. Have your own AI key? Add it on the website and scan as much as your key allows.

[Privacy policy](https://catphishai.com/privacy)

## What's new in 1.8.0

- The result is now the biggest thing you see, and the advice is easier to read.
- The toolbar, the inbox card and the welcome page follow your light or dark setting.
- Plainer words, bigger buttons and a clearer outline when you use the keyboard.
- After you answer "Was this right?", your keys no longer reach Gmail's or Outlook's shortcuts.
- What a scan sends, what you agree to and the permissions are the same.

## What's new in 1.7.1

- 3 free AI scans a day without an account. 10 a day with a free account.
- Nothing found now needs an AI review. If it didn't run, you see Can't confirm.
- CatPhish asks for your agreement again, because every guest scan, not only the first each day, can send a filtered excerpt to Anthropic (Claude) and open links in a separate browser on our server.
- No new permissions.

## What's new in 1.7.0

- Three plain results: Likely scam, Can't confirm and Nothing found. The number moved into the details.
- Every result lists which checks ran, which were skipped and what left your device.
- Signed-in scans keep going with basic checks after the daily AI scans.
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
- **Reviewer instructions:** Open the toolbar, paste “Please check this message” and select **Check a message**. Choose **Agree and scan** to run a guest check without a CatPhish account. To test in Gmail or Outlook, open a sample message and click the corner badge. Choose a screenshot in the toolbar or select **Investigate deeper** after a signed-in scan. Select **Withdraw consent** in the toolbar to reset the disclosure. Signed-in features use a CatPhish session from the same Chrome profile.

Before submission, verify the contact address and live policy, confirm the privacy certifications, test the packaged build in real Gmail and Outlook and review the selected countries and visibility. The ZIP, screenshots and this document are separate uploads or dashboard fields.

See Google’s [privacy practices guidance](https://developer.chrome.com/docs/webstore/cws-dashboard-privacy), [Limited Use policy](https://developer.chrome.com/docs/webstore/program-policies/limited-use) and [image requirements](https://developer.chrome.com/docs/webstore/images).

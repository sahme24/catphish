# Chrome Web Store submission

## Listing copy

**CatPhish AI: scam & phishing checker**

Paste this into the description field of both stores:

```text
CatPhish AI checks suspicious emails, texts and links for signs of a scam, and tells you what to do next in plain English. It is a free, not-for-profit, open-source project.

HOW IT WORKS
• Open a message in Gmail or Outlook on the web and click the CatPhish badge. Or click CatPhish in your toolbar to paste a message or link, or choose a screenshot.
• You get one of three results: Likely scam, Be careful or Nothing found.
• Every result explains why, what to do next, and what to do if you already clicked.

WHAT IT CHECKS
• Look-alike web addresses and links on known scam lists
• Where links really lead
• Pressure, threats and common scam stories, with support for 10 languages
• An AI review by Claude, made by Anthropic

FREE TO USE
• No account needed: 3 AI scans a day
• Free account: 10 AI scans a day, then basic scans with no daily limit
• Basic scans have no AI review and don't open links

PRIVACY
CatPhish only checks messages you choose to scan, and asks for your permission before the first one.

When you scan, our server gets your pasted text or screenshot, or the open email. From Gmail that is every header except Bcc (addresses, dates, the mail servers it passed through, sign-in results) and the plain text and HTML, with attachment contents, embedded files and pictures removed in your browser. From Outlook it is the sender, Reply-To, subject, first 2,000 visible characters and up to 25 links. We don't keep the message body. If you're signed in, we save a summary with the sender, subject and result.

Security services may receive links, domains and IP addresses. On an AI scan, with or without an account, Claude may receive a filtered part of the message, and our server may open links in a separate browser, never in yours. Opening a link can alert the sender. Filtering can miss private details, so remove anything sensitive first.

You can withdraw your consent in the toolbar at any time.

OPTIONAL: FAKE "PASTE THIS COMMAND" PAGE WARNINGS
Off by default. Turn it on in the toolbar to get a full-page warning when a website puts a command on your clipboard and tells you to paste it into Windows Run, Terminal or PowerShell, a common fake human check. Turning it on asks for access to all sites. Turning it off stops the checks on every page. The check runs on your device and sends nothing to CatPhish. It catches many of these fake checks, not all of them.

GOOD TO KNOW
"Nothing found" means our checks found no warning signs. It doesn't guarantee a message is safe. If you're unsure, contact the company through its official app or a phone number you already trust.

No ads, no subscriptions, and we never sell your data.

Source code: https://github.com/sahme24/catphish
If you like CatPhish, I'd appreciate a star on GitHub.

Privacy policy: https://catphishai.com/privacy
Support: catphish.support@gmail.com
```

## What's new in 1.9.2

- New and off by default: a warning for fake "paste this command" pages on every website. Turn it on in the toolbar. When a page with a fake check puts a command on your clipboard that downloads code and tells you to paste it into Windows Run, Terminal or PowerShell, CatPhish replaces it with one clear warning page.
- It runs on your device and sends nothing to CatPhish. It warns about many fake human checks, not all of them.
- Turning it on asks for access to all sites at that moment. Turning it off removes the page scripts, so nothing runs on websites. The browser keeps the site access until you remove the extension or change it in the browser's extension settings, because in Chrome giving it back would also stop scans. Nothing changes for people who leave it off.
- Sign in without leaving your email: sign-in opens in a new tab that closes by itself, and CatPhish checks the email again right away.
- The extension stays signed in even when your browser keeps the website's cookies separate, as in private windows or strict privacy settings. Sign out any time from the toolbar.
- Out of free guest scans? The card now says so plainly, with one button to sign in free.
- Bug fixes and detection improvements.

## What's new in 1.9.1

- Long scans no longer stop with "Connection lost". They now finish in Firefox and Chrome.
- In Outlook, CatPhish reads the sender from the From line. Before, it could read your own address from the To line and send it with the scan. In Gmail, it no longer sends your own address as the Reply-To.
- If a guest scan fails on our server before it opens a link or asks the AI, you get that scan back, at most once a day.
- Results say Likely scam, Be careful or Nothing found. If the AI review didn't run, you see Nothing found by our checks in grey, not green, and the card says so.
- Clearer wording when guest scans come back: "More guest scans tomorrow at 12:00 AM".
- No new permissions. CatPhish no longer reads your address from the To line. The first 2,000 characters of the message still go with a scan, as before, so remove anything private first.

## What's new in 1.9.0

- A new look that matches catphishai.com: an orange header with a peeking cat in the toolbar, and a clearer box for adding a screenshot.
- The card on Gmail and Outlook and the welcome page have the same new look.
- Already live on our server, no update needed: CatPhish now spots common scam stories (a parcel on hold, an unpaid toll, a tax refund) in emails, not only in texts.
- Also live: it sees through scam words hidden with accent marks, like "pássword" or "bítcoin".
- No new permissions, and a scan sends the same things as before.

## What's new in 1.8.2

- New name, because CatPhish checks texts, links and screenshots too, not only email.
- Nothing else changed.

## What's new in 1.8.1

- After a week and 5 scans, CatPhish may ask for a store rating. Say no once and it won't ask again.
- No new permissions, and a scan sends the same things as before.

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
- **Storage permission:** Saves the local consent version, a scan count that times the rating question, and session-only results so users can revisit a result without resending an email.
- **Mail access:** Places a badge on an open Gmail or Outlook message, reads its fields when the user requests a scan and checks the browser’s cache by message ID after consent.
- **CatPhish host access:** Sends the requested scan to the HTTPS API and allows the browser to include the CatPhish session for signed-in checks. Also sends the Yes, No or Not sure answer when the user chooses one.
- **Optional `scripting` and all-sites access (`http://*/*`, `https://*/*`):** Asked for only when the user turns on the off-by-default "Warn me about fake 'paste this command' pages on every website" setting. Turning it off unregisters the page scripts and removes `scripting`. The host access is not removed by the extension, because in Chrome removing `https://*/*` also removes the required `https://catphishai.com/*` access and scans fail; it is unused while the setting is off. While it is on, the extension registers a small script on pages that notices when the page itself writes a command to the clipboard and shows CatPhish's own warning page if the command downloads or runs remote code and the page tells the user, with a fake-check reason, to paste it into Windows Run, Terminal or PowerShell. It runs entirely on the device: no page text, copied text or address is sent anywhere, and the clipboard is never read back, changed or cleared.
- **Remote code:** All executable code ships in the ZIP. The API returns data.
- **Data use:** Review the dashboard categories against the deployed policy. Include personal communications, personally identifiable information, website content, authentication information for signed-in sessions and IP-related location data. Disclose the links and user-selected screenshots supplied for analysis. Mail message IDs stay in the browser. The "Was this right?" answer carries the case number and the result, never message content. Check any additional categories that apply to the actual deployment.
- **Images:** Use the 128×128 icon in `icons/`, the 440×280 small promo tile in `store-assets/promo-440x280.jpg`, and the 1280×800 `store-verdict.png` and `store-consent.png` from the [browser check](README.md#build-and-test). Both screenshots use a labelled demonstration inbox with synthetic data.
- **Reviewer instructions:** Open the toolbar, paste “Please check this message” and select **Check a message**. Choose **Agree and scan** to run a guest check without a CatPhish account. To test in Gmail or Outlook, open a sample message and click the corner badge. Choose a screenshot in the toolbar or select **Investigate deeper** after a signed-in scan. Select **Withdraw consent** in the toolbar to reset the disclosure. To sign in, select **Sign in** on a guest result or **Sign in free** when guest scans run out: a catphishai.com tab opens and closes itself after sign-in. **Sign out** is in the toolbar.

Before submission, verify the contact address and live policy, confirm the privacy certifications, test the packaged build in real Gmail and Outlook and review the selected countries and visibility. The ZIP, screenshots and this document are separate uploads or dashboard fields.

See Google’s [privacy practices guidance](https://developer.chrome.com/docs/webstore/cws-dashboard-privacy), [Limited Use policy](https://developer.chrome.com/docs/webstore/program-policies/limited-use) and [image requirements](https://developer.chrome.com/docs/webstore/images).

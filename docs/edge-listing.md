# Microsoft Edge Add-ons listing

Everything needed to put CatPhish on [Microsoft Edge Add-ons](https://microsoftedge.microsoft.com/addons).
The text is adapted from [extension/store-listing.md](../extension/store-listing.md).
When that file changes, update this one to match.

The Edge listing uses the same zip as Chrome (`catphish-X.Y.Z.zip` from
`extension/package.sh`). Edge reads the name and short description from the
manifest, so they can't be edited in Partner Center.

## Listing fields

| Field | Value |
| --- | --- |
| Publisher name shown in the store | **CatPhish** (the publisher display name set when the Partner Center account is registered) |
| Extension name | CatPhish AI: scam & phishing checker (from the manifest) |
| Short description | Check Gmail, Outlook, pasted messages and screenshots for scams. See warning signs, link previews and what to do next. (from the manifest) |
| Category | **Productivity**. If Partner Center lists a privacy or security category, choose that instead, to match the Chrome listing's Privacy & Security. |
| Website | https://catphishai.com |
| Support contact | catphish.support@gmail.com |
| Privacy policy URL | https://catphishai.com/privacy |
| Mature content | No |
| Visibility | Public |
| Markets | All markets |
| Search terms (at most 7, 30 characters each) | phishing, scam checker, email security, Gmail, Outlook, fraud, link checker |

## Description

Paste this into **Description** on the **Details for English** page. Edge needs
250 to 10,000 characters.

```text
CatPhish AI checks suspicious emails, texts and links for signs of a scam, and tells you what to do next in plain English. It is a free, not-for-profit, open-source project.

HOW IT WORKS
• Open a message in Gmail or Outlook on the web and click the CatPhish badge. Or click CatPhish in your toolbar to paste a message or link, or choose a screenshot.
• You get one of three results: Likely scam, Can't confirm or Nothing found.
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

When you scan, our server gets your pasted text or screenshot, or the open email's sender, Reply-To, subject, first 2,000 visible characters and up to 25 links. We don't keep the message body. If you're signed in, we save a summary with the sender, subject and result.

Security services may receive links, domains and IP addresses. On an AI scan, with or without an account, Claude may receive a filtered part of the message, and our server may open links in a separate browser, never in yours. Opening a link can alert the sender. Filtering can miss private details, so remove anything sensitive first.

You can withdraw your consent in the toolbar at any time.

GOOD TO KNOW
"Nothing found" means our checks found no warning signs. It doesn't guarantee a message is safe. If you're unsure, contact the company through its official app or a phone number you already trust.

No ads, no subscriptions, and we never sell your data.

Source code: https://github.com/sahme24/catphish
Privacy policy: https://catphishai.com/privacy
Support: catphish.support@gmail.com
```

## Images

| Edge field | File |
| --- | --- |
| Extension logo (1:1, at least 128 x 128, 300 x 300 recommended) | `extension/icons/icon-128.png` |
| Small promotional tile (440 x 280) | `extension/store-assets/promo-440x280.jpg` |
| Screenshots (1280 x 800, up to 6) | `store-verdict.png` and `store-consent.png`, made by `python extension/test/badge_check.py <folder>` (a labelled demo inbox with synthetic data) |

## Privacy page answers

- **Single purpose:** Check a message or link the user selects for phishing and explain the result.
- **Permission justification, `storage`:** Saves the local consent version, a scan count that times the rating question, and session-only results so users can revisit a result without resending an email.
- **Permission justification, Gmail and Outlook hosts:** Places a badge on an open Gmail or Outlook message and reads its fields only when the user asks for a scan.
- **Permission justification, optional `scripting` and all-sites access:** Asked for only when the user turns on the off-by-default "Warn me about fake 'paste this command' pages on every website" setting. Turning it off unregisters the page scripts and removes `scripting`. The host access is kept, because removing `https://*/*` would also remove the required `https://catphishai.com/*` access and stop scans; it is unused while the setting is off. A small on-device script notices when a page writes a command to the clipboard and shows CatPhish's own warning page if the command downloads or runs remote code and the page tells the user, with a fake-check reason, to paste it into Windows Run, Terminal or PowerShell. Nothing is sent anywhere and the clipboard is never changed.
- **Permission justification, `https://catphishai.com/*`:** Sends the requested scan to the CatPhish HTTPS API, with the browser's CatPhish session for signed-in checks, and sends the Yes, No or Not sure answer when the user picks one.
- **Remote code:** No, I am not using remote code. All executable code ships in the zip and the API returns data only.
- **Data usage:** Tick the same categories as the Chrome listing: personal communications, personally identifiable information, website content, authentication information (signed-in sessions) and location (IP address). Then tick the certifications. Check them against the live policy at https://catphishai.com/privacy before you submit.
- **Privacy policy URL:** https://catphishai.com/privacy

## Notes for certification

```text
Open the toolbar, paste "Please check this message" and select Check a message. Choose Agree and scan to run a guest check without a CatPhish account. To test in Gmail or Outlook on the web, open a sample message and click the corner badge. Choose a screenshot in the toolbar, or select Investigate deeper after a signed-in scan. Select Withdraw consent in the toolbar to reset the disclosure. Signed-in features use a CatPhish session from the same browser profile.
```

## What the owner does once in Partner Center

The Edge API can update an extension but can't create one, so the first
version goes in by hand. After that, the release workflow uploads each new
version to the draft (see [releasing.md](releasing.md)).

1. **Register.** Go to [Partner Center](https://partner.microsoft.com/dashboard/microsoftedge/public/login?ref=dd)
   and sign up for the Microsoft Edge program. Registration is free. Set the
   **publisher display name** to `CatPhish`. That name is what the store
   shows, so don't use a personal name.
2. **Create the extension.** **Microsoft Edge**, **Overview**, **Create new
   extension**, then drop in `catphish-X.Y.Z.zip` from the latest release run
   (its artifact) or from `extension/package.sh`.
3. **Availability:** Public, all markets.
4. **Properties:** category, website, support contact and mature content from
   the table above.
5. **Privacy:** the answers above.
6. **Store listings**, **Details for English:** paste the description, add the
   logo, promotional tile, screenshots and search terms.
7. **Publish**, paste the notes for certification, and **Publish** again.
   Certification can take up to seven business days.
8. **Turn on the API for the release workflow.** **Publish API**, enable the
   new experience, **Create API credentials**, and store the Client ID, API
   key and Product ID as `store-release` environment secrets, as described in
   [releasing.md](releasing.md#microsoft-edge-add-ons).
9. When the listing is live, add its link next to the Chrome and Firefox links
   in `extension/README.md` and on the website.

Microsoft's guide: [Publish a Microsoft Edge extension](https://learn.microsoft.com/microsoft-edge/extensions/publish/publish-extension).

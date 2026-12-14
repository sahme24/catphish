# CatPhish extension privacy policy

Updated December 14, 2026

CatPhish checks messages for phishing when you request a scan. Before your first
scan, choose **Agree and scan** to allow both the message badge and the toolbar
scanner to send data to CatPhish. **Cancel** leaves the message on your device.
The
[public policy](https://catphishai.com/privacy)
also covers the website.

## What we read

- In Gmail and Outlook on the web, the extension locates the open message to
  position its badge. After consent, it can use the message ID to look up a
  previous result locally. Opening a message does not send it to CatPhish.
- When you select the badge to scan, CatPhish receives the sender name and address,
  Reply-To if present, subject, first 2,000 characters of visible body text and
  up to 25 visible HTTP or HTTPS link targets. The body may include visible quoted
  text or additional written URLs. The extension does not fetch attachments,
  search your mailbox or scan other tabs.
- When you submit text in the toolbar, CatPhish receives the text you entered.
  Avoid submitting passwords, one-time codes and confidential information.

## How scans work

The extension sends the selected data over HTTPS to the CatPhish scan API.
Chrome may include a CatPhish session cookie to identify a signed-in account.
The extension does not request access to Chrome’s cookie store.

CatPhish checks the message and may send selected links, domains or IP addresses
to reputation services such as URLhaus, VirusTotal, AbuseIPDB and domain
registries. Guest scans skip browser visits and AI. Signed-in scans may also
visit selected links and send a filtered subject, a redacted excerpt, domains,
findings and landing page observations to Anthropic for AI analysis. The
extension never sends an API key of yours. A Claude or OpenRouter key added on
the CatPhish website applies only to scans made there; with an OpenRouter key,
that analysis is sent through OpenRouter to the provider of the model you chose
(Anthropic, OpenAI or Google). Redaction can miss sensitive data. A visit may alert
the site operator, trigger tracking or consume a one-time link. If a proxy is
configured, the proxy provider may see the destinations.

CatPhish uses this information to check messages, explain results, keep scan
history for signed-in users and protect the service from abuse. We do not sell
your data or use it for advertising. CatPhish’s use of information received
through the extension follows the Chrome Web Store User Data Policy, including
its Limited Use restrictions.

## Storage

- The extension stores the consent version locally until you withdraw it or
  uninstall. It keeps cached results keyed by message ID and a short list of
  recent verdicts for the browser session. Results can include excerpts from
  the findings or AI explanation. The recent list uses generic labels.
- CatPhish stores signed-in scan summaries including sender, subject, main link
  domain, score, verdict and timestamp. It does not store the original message
  body in scan history. Guests have no account history. CatPhish uses a
  short-lived hashed IP counter for guest limits. Server access logs can include
  your IP address. See the public policy for more about retention.

## Your choices

Select **Withdraw consent** in the toolbar popup to clear the extension’s
session results and require fresh consent. This cannot recall a request already
sent or erase account history. For support or deletion, sign in to
[send a private request](https://catphishai.com/privacy#contact).
Resend, an email delivery service, sends it to CatPhish's private support inbox,
hosted by Google (Gmail), with your account email and what you write. Our own copy is removed once it is resolved.
You can also email [catphish.support@gmail.com](mailto:catphish.support@gmail.com) for help or deletion requests.
Never post a message, scan report or account information in a public issue.

CatPhish is not intended for children under 13. We will update this page and its
date if our practices change.

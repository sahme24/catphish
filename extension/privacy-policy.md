# CatPhish extension privacy policy

Updated December 22, 2026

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
- When you select the badge to scan in Gmail, the extension asks Gmail for that
  one email's original (what "Show original" shows). Before anything leaves your
  browser it removes:
  - every Bcc header (Bcc, Resent-Bcc, X-Bcc and any other name ending in
    -Bcc);
  - the contents of every attachment and of every part that has a file name,
    including calendar, contact and spreadsheet files (their names and types
    stay);
  - pictures and files written into the text (data: links, uuencoded or yEnc
    blocks, long base64 runs);
  - any part it can't read for certain, including text in a character set
    other than the common ASCII-based ones.

  CatPhish then receives every other header, exactly as Gmail stores it: From,
  To, Cc, Reply-To, Subject, Date, Message-ID, the Received lines of each mail
  server it passed through, the sign-in results (SPF, DKIM, DMARC) and the rest,
  including Gmail's own. It also receives the plain text and HTML of the email
  and of any email forwarded inside it. Our server reads it in memory and
  doesn't keep it. That includes the SpamAssassin spam filter on our own
  server: if it gives the email 7 points or more, that alone adds 20 points to
  the CatPhish score, so the result can't be Nothing found. If Gmail doesn't return the
  original, or it is larger than 2 MB, the scan sends what it sends in Outlook.
- When you select the badge to scan in Outlook, CatPhish receives the sender
  name and address, Reply-To if present, subject, first 2,000 characters of
  visible body text and up to 25 visible HTTP or HTTPS link targets. The body
  may include visible quoted text or additional written URLs.
- The extension does not fetch attachment contents, search your mailbox or
  scan other tabs.
- The toolbar sends the text or screenshot you choose. The server extracts
  text from screenshots. Original images are not added to your history.
  The extension cannot take screenshots of your tabs.
  Avoid submitting passwords, one-time codes and confidential information.

## How scans work

The extension sends the selected data over HTTPS to the CatPhish scan API.
When you sign in from the extension (version 1.9.2 or later), it keeps its own
CatPhish sign-in and sends it with each scan to identify your account. Before
that, your browser may include the website's sign-in cookie instead. The
extension does not request access to your browser's cookie store.

CatPhish checks the message and may send selected links, domains or IP addresses
to reputation services such as URLhaus, VirusTotal, AbuseIPDB and domain
registries. The extension asks for your agreement before the first scan. With it,
every guest scan (3 per network each UTC day), and the 10 daily AI scans of a
signed-in account, may visit selected links from a separate browser on our server
and send a filtered subject, a redacted excerpt, domains, findings and landing
page observations to Anthropic (Claude) for AI analysis. Signed-in scans after
that use basic checks, with no AI and no visits. If the shared daily AI budget is
used up, nothing goes to Anthropic, but a scan may still visit links. Every result
lists which checks ran and what was sent.

Version 1.6 and 1.7.0 asked about AI and link visits on the first guest scan of
the day only. If you agreed to that text, version 1.7.1 asks you again and sends
nothing until you agree.

The extension never sends an API key of yours. An API key (Claude, OpenAI or
Google) added on the CatPhish website applies only to scans made there, and that
analysis goes to the company the key belongs to. With an OpenRouter key, the
analysis is sent through OpenRouter to the provider of the model you chose
(Anthropic, OpenAI or Google). Redaction can miss sensitive data. A visit may alert
the site operator, trigger tracking or consume a one-time link. Signed-in
users can request an additional Claude investigation with the same protections.
Neither uploaded images nor sandbox captures are sent to the AI. If a proxy is
configured, the proxy provider may see the destinations.

CatPhish uses this information to check messages, explain results, keep scan
history for signed-in users and protect the service from abuse. We do not sell
your data or use it for advertising. CatPhish’s use of information received
through the extension follows the Chrome Web Store User Data Policy, including
its Limited Use restrictions.

## Fake "paste this command" page warnings (Firefox only, optional, off by default)

In the toolbar popup you can turn on **Warn me about fake "paste this command"
pages on every website**. Turning it on asks your browser for access to all
sites at that moment. While it is on, a small script on each page notices when
the page itself puts text on your clipboard. It replaces the page with
CatPhish's own warning page only when that text is a command that downloads or
runs code from elsewhere, the page tells you to paste it into the Windows Run
box, Terminal, PowerShell or the File Explorer address bar, and it gives a
fake-check reason such as "verify you are human" or a fake error or update.

Turning it off removes the scripts from every page and gives back the scripting
permission, so nothing runs on websites. Your browser keeps the all-sites
access you gave until you remove the extension or change its site access in
the browser's extension settings, because in Chrome giving it back would also
cut the extension's connection to CatPhish and stop scans. While the setting is
off, CatPhish does nothing with that access.

All of this runs on your device. The page's text, the copied text and the page
address are never sent to CatPhish or anyone else, and nothing is stored except
the sites you mark with **I trust this site**, which stay in the browser until
you uninstall. The extension never reads back, changes or clears your
clipboard. It warns about many fake human checks and fake fixes, not all of
them, so it is no guarantee.

## Was this right?

Under a result you can answer Yes, No or Not sure. If you pick No, we ask whether
it was a scam or a real message. CatPhish records the answer, the case number and
the result it was about, never message content. When you are signed in, the answer
is linked to your account. The public policy explains how answers are used.

## Storage

- The extension stores the consent version locally until you withdraw it or
  uninstall. It keeps cached results keyed by message ID and a short list of
  recent results for the browser session. The recent list uses generic labels.
  The open card or popup can hold a scan excerpt, links, AI summary and
  sandbox captures in memory. The session cache keeps the result, the risk score, the names of the checks
  and the action plan. It excludes those captures, links, AI text and the case used
  for deeper investigation. Changing messages clears the live evidence.
- The welcome page opens once after install. It stores nothing. From version
  1.9.2 it asks catphishai.com once whether Sign in with Microsoft is set up,
  so it only shows that button when it works. The request has no cookies and
  nothing about you or your mail, and our server keeps nothing from it.
- From version 1.9.2, signing in from the extension opens catphishai.com in a
  new tab, which closes itself when you're done. The extension then keeps its
  own sign-in, which works only with CatPhish, until you choose **Sign out** in
  the toolbar or uninstall. Signing out there doesn't sign you out of the website.
- From version 1.8.1, the extension keeps a count of your scans, the date of the
  first one and whether it has asked you for a store rating. It only uses this to
  time the question. It never leaves your device and stays until you uninstall.
- CatPhish stores signed-in scan summaries including sender, subject, main link
  domain, score, result and timestamp. It does not store the original message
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

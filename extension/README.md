# CatPhish AI browser extension (Chrome and Firefox)

Check an open Gmail or Outlook message, or paste a message or link into the toolbar.
CatPhish gives one of three plain results (Likely scam, Be careful or Nothing found), lists
which checks ran and what left your device, and gives a short plan for what to do next.
Nothing found means the AI review and every check that ran found no warning signs. It is not a guarantee.

CatPhish is a free, not-for-profit, open-source project.

## Install and use

[Install from the Chrome Web Store](https://chromewebstore.google.com/detail/odannfdijmddamkgnfgodpklipcpimoo) for Chrome, Brave or Edge, or from [Firefox Add-ons](https://addons.mozilla.org/firefox/addon/catphish-ai-scam-email-checker/) for Firefox. The steps below are for testing an unpacked build.

1. Unzip the extension package or download this repository.
2. Open `chrome://extensions`, enable **Developer mode** and choose **Load unpacked**.
   Select the directory containing the extension’s [manifest](manifest.json).
3. A welcome page opens once after the first install. Signing in is optional.
4. Refresh Gmail or Outlook and open a message. Select the round badge at the
   bottom right of the message. You can also use the toolbar to paste text or choose a screenshot up to 5 MB.
5. Read the disclosure and choose **Agree and scan** or **Cancel**. Your choice
   to allow scans applies to both entry points. Opening a message alone never
   sends it to CatPhish.
6. Read the result, the reasons and the suggested next step. Press Escape or select the
   badge to close the card. Reopening the same message can show a cached result.
   Choose **Scan again** for a fresh assessment.

3 free AI scans a day without an account. 10 a day with a free account. An AI
scan includes the AI review and can open links in a separate browser on our
server. After 10 AI scans, basic scans keep going with no daily limit. A basic
scan has no AI review and opens no links, and the result says so. If the AI
review didn't run, a message with no warning signs says Nothing found by our checks. Limits
reset at midnight UTC. Expand a domain to see its capture, when available.

Hi, I'm Salman. I build CatPhish and keep it running, and it's free for everyone. Did it get one wrong? Tell me at catphish.support@gmail.com and I'll look into it. Need more AI scans? Add your own AI key on the website and scan as much as your key allows.

People who agreed in version 1.6 or 1.7.0 are asked again in 1.7.1, because
every guest scan, not only the first each day, can now send a filtered excerpt
to Anthropic (Claude) and open links. People who agreed in 1.8 are asked again,
because a Gmail scan now sends every header except Bcc and the text, with the
contents of attachments removed ([original.js](content/original.js)), so the
server's spam filter can read it. Nothing is sent until they agree, and
**Cancel** closes the box. The consent version and the marker sent with a scan
(`extension-v4`) are both in [privacy.js](content/privacy.js), and change together.

**Investigate deeper** uses a separate signed-in allowance. The button
appears on eligible, fresh results. Browser cookie settings can prevent the
session from being recognized. A cached result never contains a screenshot.
The toolbar popup, the card and the welcome page follow the browser's light or dark setting.
The badge is red with `!` for Likely scam, amber with `?` for Be careful and
green with `–` for Nothing found. The risk score is in the card's details.

**Was this right?** sends Yes, No or Not sure with the case number and the
result it was about. It never sends message content. AI keys of your own work
only on the website, so the card links there when the daily AI scans run out.

After a week and 5 finished scans, a Nothing found result can end with a request
for a store rating. It stops after an answer, or after it was shown 3 times. The
count stays on the device.

Choose **Withdraw consent** in the toolbar popup to clear local results and
require approval again. See the [privacy policy](privacy-policy.md) for the
data used, recipients, retention and account deletion instructions.

## Permissions and boundaries

| Permission or location | Purpose |
| --- | --- |
| `storage` | Stores consent and a scan count (for the rating question) locally, and results for the current browser session. |
| `https://mail.google.com/*`, `https://outlook.live.com/*`, `https://outlook.office.com/*`, `https://outlook.office365.com/*`, `https://outlook.office.de/*`, `https://outlook.cloud.microsoft/*` | Places the badge and reads the selected message only when a user requests a scan. |
| `https://catphishai.com/*` | Sends scans to the CatPhish HTTPS API with the browser’s CatPhish session, if available. |

The extension requests no general tab, cookie, browsing history or all-sites
access. The worker streams HTTPS responses from `/api/scan`, `/api/scan/image`
and `/api/investigate`, and posts answers to `/api/feedback`. It rejects redirects. The guest review acknowledgement
only sends a date to `/api/guest-ai-cookie`. Server-signed evidence is valid
for 15 minutes on the same account or until a service restart. No remote
JavaScript is loaded.

In Gmail and Outlook on the web, the script uses a closed shadow root, a
debounced observer and scroll and resize events. It skips compose windows and
depends on the provider’s current markup. If a provider changes its selectors
the badge may stop appearing.

## Build and test

From the repository root, run the following commands.

```bash
python3 -m json.tool extension/manifest.json > /dev/null
node --input-type=module --check < extension/background/service-worker.js
for f in extension/content/*.js extension/popup/*.js; do
  node --check "$f"
done
./extension/package.sh
python -m pip install playwright
python -m playwright install chromium
python extension/test/badge_check.py /tmp/catphish-shots
python extension/test/investigation_check.py /tmp/catphish-shots
```

The package contains only runtime files in `extension/dist/catphish-<version>.zip`
for the Chrome Web Store, plus `catphish-firefox-<version>.zip` for
addons.mozilla.org (same files; the manifest gets `background.scripts`, an
add-on ID and the data-collection declaration Firefox requires).
The Playwright check builds the same package, extracts it into a temporary
directory and substitutes a local test API in that copy. It checks consent,
asking again after an older consent, withdrawal, the welcome page, the check list, feedback, error states, cache, keyboard use, positioning and the
popup against synthetic messages. It also writes two 1280×800 screenshots,
`store-consent.png` and `store-verdict.png`. The demo uses a labelled simulated
inbox and a stub response. Verify the unpacked store build in real Gmail and
Outlook before submission. See [Store listing and submission notes](store-listing.md).

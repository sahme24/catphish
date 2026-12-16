# CatPhish AI browser extension (Chrome and Firefox)

Check an open Gmail or Outlook message, or paste a message or link into the toolbar.
CatPhish explains the risk, which checks ran, and gives a short plan for what to do next.
A low score does not guarantee a message is safe.

## Install and use

[Install from the Chrome Web Store](https://chromewebstore.google.com/detail/odannfdijmddamkgnfgodpklipcpimoo) for Chrome, Brave or Edge. The steps below are for testing an unpacked build.

1. Unzip the extension package or download this repository.
2. Open `chrome://extensions`, enable **Developer mode** and choose **Load unpacked**.
   Select the directory containing the extension’s [manifest](manifest.json).
3. Refresh Gmail or Outlook and open a message. Select the round badge at the
   bottom right of the message. You can also use the toolbar to paste text or choose a screenshot up to 5 MB.
4. Read the disclosure and choose **Agree and scan** or **Cancel**. Your choice
   to allow scans applies to both entry points. Opening a message alone never
   sends it to CatPhish.
5. Review the score, reasons and suggested next step. Press Escape or select the
   badge to close the card. Reopening the same message can show a cached result.
   Choose **Scan again** for a fresh assessment.

Version 1.6 asks for fresh consent. An eligible first guest scan and signed-in
scans can include AI analysis and isolated link visits. Other guest scans
get basic checks. Expand a domain to see its capture, when available.
**Investigate deeper** uses a separate signed-in allowance. The button
appears on eligible, fresh results. Browser cookie settings can prevent the
session from being recognized. A cached result never contains a screenshot.
A low score with incomplete checks has an amber badge. A full low-risk result
has a green badge. Suspicious results are amber and malicious results are red.

Choose **Withdraw consent** in the toolbar popup to clear local results and
require approval again. See the [privacy policy](privacy-policy.md) for the
data used, recipients, retention and account deletion instructions.

## Permissions and boundaries

| Permission or location | Purpose |
| --- | --- |
| `storage` | Stores consent locally and results for the current browser session. |
| `https://mail.google.com/*`, `https://outlook.live.com/*`, `https://outlook.office.com/*`, `https://outlook.office365.com/*`, `https://outlook.office.de/*`, `https://outlook.cloud.microsoft/*` | Places the badge and reads the selected message only when a user requests a scan. |
| `https://catphishai.com/*` | Sends scans to the CatPhish HTTPS API with the browser’s CatPhish session, if available. |

The extension requests no general tab, cookie, browsing history or all-sites
access. The worker streams HTTPS responses from `/api/scan`, `/api/scan/image`
and `/api/investigate`. It rejects redirects. The guest review acknowledgement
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
withdrawal, coverage, error states, cache, keyboard use, positioning and the
popup against synthetic messages. It also writes two 1280×800 screenshots,
`store-consent.png` and `store-verdict.png`. The demo uses a labelled simulated
inbox and a stub response. Verify the unpacked store build in real Gmail and
Outlook before submission. See [Store listing and submission notes](store-listing.md).

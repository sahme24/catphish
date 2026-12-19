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
| Optional: `scripting`, `http://*/*`, `https://*/*` | Asked for only when you turn on **Warn me about fake "paste this command" pages on every website** in the toolbar. Turning it off removes the scripts and `scripting`, not the host access. See below. |

Unless you turn on the page guard below, the extension requests no general tab,
cookie, browsing history or all-sites access. The worker streams HTTPS responses from `/api/scan`, `/api/scan/image`
and `/api/investigate`, and posts answers to `/api/feedback`. It rejects redirects. The guest review acknowledgement
only sends a date to `/api/guest-ai-cookie`. Server-signed evidence is valid
for 15 minutes on the same account or until a service restart. No remote
JavaScript is loaded.

In Gmail and Outlook on the web, the script uses a closed shadow root, a
debounced observer and scroll and resize events. It skips compose windows and
depends on the provider’s current markup. If a provider changes its selectors
the badge may stop appearing.

## Fake "paste this command" page guard (optional)

Off by default. The toolbar popup has **Warn me about fake "paste this command"
pages on every website**. Turning it on asks for `scripting` and all-sites
access at that moment through `optional_permissions` and
`optional_host_permissions`, so the install-time permissions don't change.
Turning it off unregisters the scripts and removes `scripting`. It never
removes the host access: Chrome then also drops the required
`https://catphishai.com/*` access and scans fail with "Couldn't reach
CatPhish". The host access stays unused until the setting is on again.

While it is on, the worker registers two scripts for every page and frame,
including `about:blank` ones, at `document_start`:
[clickfix-hook.js](content/clickfix-hook.js) in the page's own world notices
when the page writes to the clipboard (`navigator.clipboard.writeText` and
`write`, `document.execCommand('copy')`, `copy` handlers that call `setData` or
`items.add` on a real copy, and blank windows the page opens), and passes every call through unchanged. It talks to the guard
over a MessagePort handed over before any page code runs, leaves nothing on
`window`, and its wrappers print like the browser's own functions.
[clickfix-guard.js](content/clickfix-guard.js) warns only when all are true:
the copied text downloads or runs code from elsewhere (`iwr | iex`, `mshta`
with a URL, `curl | sh`, `certutil -urlcache`, `msiexec /i` with a URL, a
remote `rundll32`, or base64 that decodes to one of those), the page or any
frame in the tab tells the visitor to paste it into the Run box, Terminal,
PowerShell or the File Explorer address bar, and those steps come with a
fake-check reason ("verify you are human", a CAPTCHA, a fake error or
update). A copy in a popup tab is judged with the tab that opened it. For
two minutes after a remote command is copied, the guard checks again when
the page changes, a frame loads or the person comes back to the tab, so
steps that appear late still count. Docs that show the command they copy,
local commands and known installers stay silent, and so does an article
about the trick, but only words a person can see make it one. Invisible
letters (zero-width spaces, soft hyphens and the like) are dropped before
anything is read. The warning is CatPhish's own page
([warning/](warning/warning.html)), opened in the tab with `tabs.update`, so the
site can't hide or read it. If the page holds its tab with a "Leave site?"
dialog, the warning opens in a new tab next to it. A command shown in plain
sight only excuses a fix-an-error page, never a "verify you are human" or
CAPTCHA page, and see-through, tiny or off-screen text doesn't count as shown.
The hook saves every built-in it uses at start, so a page can't switch it off
by replacing `String` or `String.prototype.slice`. It converts what the page
copies once and hands the browser that same string or list, so text that
changes on a second read never reaches the clipboard unseen. It reads a copied
selection before and after the page's own copy handler runs. The patterns in [clickfix-patterns.js](content/clickfix-patterns.js)
are generated from `threadline/clickfix.py` by `python -c "from tools import clickfix_js; clickfix_js.write()"`,
and `tests/test_clickfix_guard.py` fails while the two differ.

Everything runs on the device. Nothing is sent to CatPhish, and the clipboard
is never read back, changed or cleared. **I trust this site** stores the site's
host name locally. It warns about many fake checks, not all of them.
`python extension/test/clickfix_guard_check.py` tries it in Chromium.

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

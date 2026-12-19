# Releasing the browser extension

The workflow [`.github/workflows/release-extension.yml`](../.github/workflows/release-extension.yml)
builds the extension and sends it to the stores. For Chrome and Edge it stops
at a draft, and a person makes the last click. Firefox is different: AMO has no
drafts and can approve a new listed version automatically, so the workflow
uploads to AMO only when you run it by hand with **firefox** ticked. A version
bump or a tag never uploads to AMO by itself.

| Store | What the workflow does | What you do after |
| --- | --- | --- |
| Chrome Web Store | Uploads the zip as a **draft** (Chrome Web Store API v2 `upload`). | Open the item in the [Developer Dashboard](https://chrome.google.com/webstore/devconsole/), check it, then **Submit for review**. |
| Microsoft Edge Add-ons | Uploads the zip to the **draft submission** (Edge Publish API v1.1). | Open the extension in [Partner Center](https://partner.microsoft.com/dashboard/microsoftedge/overview), check it, then **Publish** to send it for certification. |
| Firefox (AMO) | Nothing on a version bump or tag. Only from **Run workflow** with **dry_run** unticked and **firefox** ticked: uploads the Firefox zip and creates a new **listed version** (AMO API v5). | Nothing more is asked of you: that version can go live as soon as AMO approves it, possibly within minutes and without another click. Run it only when you are ready for Firefox users to get it. |

The workflow never calls Chrome's `publish` or Edge's `POST /submissions`.
`tests/test_store_release.py` checks that, and that the Firefox step only runs
from a hand-run with **firefox** ticked.

## Step 1: the approval gate (before any secret)

Create this first. Until it exists, don't add any store secret.

The upload job uses the GitHub environment `store-release`. Nothing in that job
runs until someone approves it.

1. GitHub, **Settings**, **Environments**, **New environment**, name it
   `store-release`.
2. Tick **Required reviewers** and add yourself. Leave **Prevent self-review**
   off, or you can't approve your own release.
3. Under **Deployment branches and tags**, choose **Selected branches and
   tags** and add the branch `main` and the tag pattern `extension-v*`.
4. Only now add the secrets below, as **Environment secrets** of
   `store-release`, never as repository secrets. Then only the approved upload
   job can read them.

From a terminal, `gh secret set NAME --env store-release --repo sahme24/catphish`
asks for the value without echoing it or saving it in your shell history.

A store whose secrets are missing is skipped with a notice, so you can set up
one store at a time.

## When it runs

- **A version bump on `main`.** A push to `main` that changes the `version` in
  `extension/manifest.json`. A change to the manifest that keeps the same
  version only prints a notice. Bumps merged before this workflow existed
  never trigger it.
- **A tag `extension-vX.Y.Z`.** The tag must match the manifest version, or the
  run fails. Use a tag or a bump on `main` for a version, not both: if both run,
  approve one and reject the other.
- **By hand.** Actions, **Extension release**, **Run workflow**. With
  **dry_run** ticked (the default) it builds and checks the zips and uploads
  nothing. Unticked, it uploads Chrome and Edge drafts from `main` or an
  `extension-v` tag only. With **firefox** ticked as well (off by default) it
  uploads to Firefox AMO only.
- **Pull requests** that touch the workflow, `tools/store_release.py`,
  `extension/package.sh` or `extension/manifest.json` get a dry run. They never
  upload.

Every run does the same checks before anything leaves GitHub: the manifest
parses and its version is a plain number like `1.9.0`, every extension script
passes `node --check`, `tests/test_copy.py` and `tests/test_store_release.py`
pass, the two Playwright checks in `extension/test/` pass, then
`extension/package.sh` builds the zips and `tools/store_release.py verify`
checks them (same files in both zips, every file matches the source, the
Firefox manifest is the source manifest with only the Firefox settings
changed, versions match). The run summary lists each zip's SHA-256, and the
zips are kept as a run artifact for 30 days.

After approval, the upload job builds the zips again from the same commit with
`extension/package.sh` and compares the SHA-256 of every file inside both zips
with the downloaded artifact. Any difference stops the job before any upload.
(Whole-zip hashes can't be compared: `package.sh` stores file times, so two
builds of the same commit never have the same zip bytes.)

## Releasing a version

1. Raise `version` in `extension/manifest.json` and `version=` in `app.py`,
   and add a `## What's new in X.Y.Z` section to `extension/store-listing.md`
   (`tests/test_copy.py` checks all three). The Firefox release notes are
   taken from that section.
2. Merge to `main`. The **Extension release** run starts.
3. In the run, check the build job and the zip hashes, then **Review
   deployments**, tick `store-release`, **Approve and deploy**. Chrome and Edge
   get drafts.
4. Finish in Chrome and Edge as in the table above.
5. When you want the version on Firefox, run **Extension release** by hand on
   `main` with **dry_run** unticked and **firefox** ticked, and approve it.
   That run uploads to Firefox only: Chrome and Edge are skipped.

If an upload fails for another reason, fix the cause and re-run the failed
job. Each store is tried even when another one failed.

## Secrets

Never paste these into an issue, a pull request, a commit or a chat. The
workflow passes each one only to the step that needs it, never prints them,
and masks the short-lived access token it makes from them.

### Chrome Web Store

| Secret | What it is |
| --- | --- |
| `CHROME_CLIENT_ID` | OAuth client ID from Google Cloud |
| `CHROME_CLIENT_SECRET` | OAuth client secret from Google Cloud |
| `CHROME_REFRESH_TOKEN` | Refresh token for the `chromewebstore` scope |
| `CHROME_PUBLISHER_ID` | Your publisher ID from the Developer Dashboard |

Optional repository variable (not secret): `CHROME_EXTENSION_ID`. It defaults
to the live item, `odannfdijmddamkgnfgodpklipcpimoo`.

How to create them (Google's guide:
[Use the Chrome Web Store API](https://developer.chrome.com/docs/webstore/using-api)):

1. The Google account that owns the item needs 2-Step Verification on.
2. In the [Google Cloud Console](https://console.cloud.google.com/), create a
   project (for example `catphish-release`). Search for **Chrome Web Store API**
   and press **Enable**.
3. **OAuth consent screen**: choose **External**, fill in the app name, support
   email and developer contact, skip the scopes page, and add your own Google
   account under **Test users**.
4. Then set the consent screen's **Publishing status** to **In production**.
   While it says **Testing**, Google expires the refresh token after 7 days and
   the Chrome upload starts failing. You don't need Google's verification for
   your own account: you see an "unverified app" warning once, and continue.
5. **Credentials**, **Create credentials**, **OAuth client ID**, type **Web
   application**. Add `https://developers.google.com/oauthplayground` under
   **Authorized redirect URIs**. Create it. The client ID and client secret are
   `CHROME_CLIENT_ID` and `CHROME_CLIENT_SECRET`.
6. Open the [OAuth 2.0 Playground](https://developers.google.com/oauthplayground).
   Press the gear icon, tick **Use your own OAuth credentials** and paste the
   client ID and secret. In **Input your own scopes** enter
   `https://www.googleapis.com/auth/chromewebstore`, press **Authorize APIs**
   and sign in with the account that owns the item. Press **Exchange
   authorization code for tokens** and copy the **Refresh token**. That is
   `CHROME_REFRESH_TOKEN`. Afterwards, remove the Playground redirect URI from
   the client if you like: the workflow doesn't need it.
7. In the [Developer Dashboard](https://chrome.google.com/webstore/devconsole/),
   open **Publisher**, **Settings** and copy the **Publisher ID**. That is
   `CHROME_PUBLISHER_ID`.

To revoke: delete the OAuth client in Google Cloud, or remove the app at
[myaccount.google.com/permissions](https://myaccount.google.com/permissions).

### Firefox (addons.mozilla.org)

| Secret | What it is |
| --- | --- |
| `AMO_JWT_ISSUER` | The API key, which looks like `user:12345:67` |
| `AMO_JWT_SECRET` | The API secret paired with it |

Optional repository variable: `AMO_ADDON_ID`. It defaults to the add-on ID in
the Firefox build, `catphish@catphishai.com`.

How to create them:

1. Sign in to AMO with the account that owns the CatPhish add-on.
2. Open [Manage API Keys](https://addons.mozilla.org/developers/addon/api/key/)
   and press **Generate new credentials**.
3. **JWT issuer** is `AMO_JWT_ISSUER`, **JWT secret** is `AMO_JWT_SECRET`.
   The secret is shown once.

To revoke: the same page has **Revoke and regenerate credentials**.

### Microsoft Edge Add-ons

| Secret | What it is |
| --- | --- |
| `EDGE_PRODUCT_ID` | The extension's Product ID in Partner Center |
| `EDGE_CLIENT_ID` | Client ID from the Publish API page |
| `EDGE_API_KEY` | API key from the Publish API page |

The Edge listing must exist before the API can update it: the first version is
uploaded by hand. See [edge-listing.md](edge-listing.md).

How to create them (Microsoft's guide:
[Use the REST API to update an extension](https://learn.microsoft.com/microsoft-edge/extensions/update/api/using-addons-api)):

1. Sign in to the [Partner Center dashboard](https://partner.microsoft.com/dashboard/microsoftedge/overview).
2. Under **Microsoft Edge**, open **Publish API**. If you see "enable the new
   experience", press **Enable** (that turns on API v1.1, which uses API keys).
3. Press **Create API credentials** and wait for it to finish.
4. Copy the **Client ID** into `EDGE_CLIENT_ID` and the new **API key** into
   `EDGE_API_KEY`. Note the key's **Expiry** date: make a new key and update
   the secret before then.
5. Open the extension's **Extension overview** page and copy the **Product
   ID** (also the GUID in the address bar). That is `EDGE_PRODUCT_ID`.

To revoke: delete the key on the **Publish API** page.

## Checking a change to this workflow

```sh
actionlint .github/workflows/release-extension.yml
REPORTIT_SANDBOX=off python -m pytest -q tests/test_store_release.py tests/test_copy.py
rm -rf extension/dist && extension/package.sh && python tools/store_release.py verify extension/dist
```

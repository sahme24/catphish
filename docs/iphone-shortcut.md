# CatPhish Quick Check

On a phone, [catphishai.com](https://catphishai.com) checks a screenshot or a
copied message with one tap, so the site no longer offers this Shortcut. It
keeps working if you have it.

Open the [signed file](../static/shortcuts/CatPhish-Quick-Check.shortcut)
in Shortcuts on iPhone or iPad. Review the actions and add it. Share a
screenshot, selected text or a URL. Running it directly uses the clipboard.
The phone extracts text, shows a preview, and asks before sending the full
text to the CatPhish server. The result shows the verdict and what to do, with buttons for why, a full
check with AI on the website, and copying the result. If today's free guest
scans are used up, it offers to sign in.

[Source](CatPhish-Quick-Check.cherri) · [Signed file](../static/shortcuts/CatPhish-Quick-Check.shortcut)

The request uses `offline: true` on the **server** and disables guest AI.
It needs internet access and consumes a guest scan. It skips link visits,
reputation lookups and AI. Use the [full scanner](https://catphishai.com/scan)
to request additional checks. Never share passwords or one-time codes.

## Alternative that opens the full scanner

Adds CatPhish to the iPhone Share menu. Share a screenshot of a suspicious text,
and the scan page opens with the words already filled in. If you open the
shortcut on its own, it uses the text you last copied.

The iPhone reads the screenshot itself. The words are passed in the part of the
address after `#`, which browsers don't send to the server, so CatPhish receives
nothing until you tap **Scan**. The sender's number isn't included.

## Build it

In the
Shortcuts app, tap **+**, name it `CatPhish`, and add these actions in order:

1. **Receive input.** Tap the shortcut's name (or the ⓘ button) and turn on
   **Show in Share Sheet**. In the *Receive* line that appears at the top, choose
   only **Images** and **Text**. Set *If there's no input* to **Get Clipboard**.
2. **Get Images from Input**, with *Shortcut Input*.
3. **If** *Images* **has any value**.
4. Inside the If: **Extract Text from Image**, with *Images*.
5. Under *Otherwise*: **Get Text from Input**, with *Shortcut Input*.
6. After *End If*: **URL Encode**, with *If Result*.
7. **Open URLs**, with `https://catphishai.com/scan#text=` followed directly by
   *URL Encoded Text*.

An optional iCloud link can be configured with `CATPHISH_IPHONE_SHORTCUT_URL`.

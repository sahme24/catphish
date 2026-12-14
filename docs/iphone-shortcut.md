# iPhone shortcut

Adds CatPhish to the iPhone Share menu. Share a screenshot of a suspicious text,
and the scan page opens with the words already filled in. If you open the
shortcut on its own, it uses the text you last copied.

The iPhone reads the screenshot itself. The words are passed in the part of the
address after `#`, which browsers don't send to the server, so CatPhish receives
nothing until you tap **Scan**. The sender's number isn't included.

## Build it

Apple only lets a shortcut be created and shared from an Apple device. In the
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

To publish it, open the shortcut's share menu, choose **Copy iCloud Link**, and
set `CATPHISH_IPHONE_SHORTCUT_URL` to that link. The home page then shows
**Add CatPhish to your iPhone** to iPhone and iPad visitors.

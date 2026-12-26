# "Check this email" in Outlook (trial)

An Outlook add-in. It puts one button on an open email, on a computer and under the three dots in the Outlook app on a phone. It isn't published, and the server side is off unless `CATPHISH_OUTLOOK_BUTTON` is on.

- `manifest.xml`: what Outlook needs to know. Outlook on phones only takes this kind of manifest.
- `pane.html`, `pane.css`, `pane.js`: the pane the button opens, served at `/outlook/pane.html`.
- `icons/`: `static/favicon.svg` in the sizes Outlook asks for.

Opening Outlook, an email or the pane reads nothing. After a tap on **Check this email** in the pane, that one email is read once and sent once to `/api/scan`: the sender, Reply-To, the subject, the first 2,000 visible characters and up to 25 links. That is what the browser extension sends from Outlook. Reply-To only comes along where Outlook can say it, which is not on phones.

Only what a person can see is sent. The email is laid out in a frame nobody sees, without loading anything it points to, and words and links that are hidden there (switched off, see-through, tiny, cut off, off the page or in the colour of their background) stay on the device. Words in the colour of their background are still sent when a picture we don't load, a shadow or something else behind them could make them readable. They never take more than half of the room from words that show for sure. If Outlook only gives the plain words, the pane says that the links weren't read.

The request carries no cookies, so it counts as a guest's check and is never saved. The pane's own code stores nothing. Microsoft's script, which every add-in must load from Microsoft, keeps a note about the Outlook version for as long as the pane is open.

## Permission

It asks for `ReadItem`, the least that can read an open email. It can't read the mailbox, and it can't send, save or change an email. Microsoft's `ReadItem` would also let an add-in open a reply window for the person to finish. This one never does, and a test fails if the code ever names a way to.

## Tests

```bash
python -m pytest -q tests/test_outlook_button.py
```

The tests run the real files against a stand-in for Microsoft's script (`tests/outlook_addin/standin.js`), in Node and in a browser.

## Putting it in one mailbox

1. On a computer, open `https://catphishai.com/outlook/manifest.xml`. It downloads.
2. Go to [aka.ms/olksideload](https://aka.ms/olksideload) and sign in. A window called **Add-Ins for Outlook** opens.
3. Choose **My add-ins**, then at the bottom **Add a custom add-in**, **Add from File**. Pick the file and accept.
4. In the Outlook app on a phone, with the same account, open an email, tap the three dots and choose **Check this email**.

To remove it, choose **...** next to it in the same window, then **Remove**.

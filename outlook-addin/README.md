# "Check this email" in Outlook (trial)

An Outlook add-in. It puts one button on an open email, on a computer and under the three dots in the Outlook app on a phone. It isn't published, and the server side is off unless `CATPHISH_OUTLOOK_BUTTON` is on.

- `manifest.xml`: what Outlook needs to know. Outlook on phones only takes this kind of manifest.
- `pane.html`, `pane.css`, `pane.js`: the pane the button opens, served at `/outlook/pane.html`.
- `icons/`: `static/favicon.svg` in the sizes Outlook asks for.

Opening Outlook, an email or the pane reads nothing. After a tap on **Check this email** in the pane, that one email is read once and sent once to `/api/scan`: the sender, Reply-To, the subject, at most 2,000 characters of its words and at most 25 of its links. That is what the browser extension sends from Outlook. Reply-To only comes along where Outlook can say it, which is not on phones.

What is clearly hidden is never sent. The email is laid out in a frame nobody sees, and words and links that are switched off, see-through, too small to read, cut off, off the page or in the colour of their background stay on the device. So do words in a box that scrolls, when something solid lies over them wherever the box is scrolled to. The frame may load nothing at all, not from the sender and not from CatPhish's own site.

What clearly shows is sent first. What somebody has to scroll to counts as well, however many boxes that scroll it is in, but when not everything fits it comes after what is in view. Sometimes the pane can't be sure: words on a picture, on a gradient that has their own colour somewhere, under something else, behind a filter, or a link that can be tapped but not seen. When it can't tell what lies on top or what a shape cuts away, it asks the browser what is at that point. For a box that scrolls, it asks the browser how far that goes, and scrolls it there to look, all in the frame nobody sees. What it can't be sure of is always sent after everything that clearly shows, in the room it leaves, and never more than 1,000 characters and 12 links of them. A word, a written-out address or a letter with its accents, in any script, always stays in one piece, unless the email itself cuts it off: one that doesn't fit in the room that is left is left out, and so are the words after it. If Outlook only gives the plain words, the pane says that the links weren't read.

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

# "Check this email" in Outlook (trial)

An Outlook add-in. It puts one button on an open email, on a computer and under the three dots in the Outlook app on a phone. It isn't published, and the server side is off unless `CATPHISH_OUTLOOK_BUTTON` is on.

- `manifest.xml`: what Outlook needs to know. Outlook on phones only takes this kind of manifest.
- `pane.html`, `pane.css`, `pane.js`: the pane the button opens, served at `/outlook/pane.html`.
- `icons/`: `static/favicon.svg` in the sizes Outlook asks for.

Opening Outlook, an email or the pane reads nothing. After a tap on **Check this email** in the pane, that one email is read once and sent once to `/outlook/check`, where it gets the same check as an email from the [button in Gmail](../gmail-addon/README.md):

| When | What goes to CatPhish | What the pane says was left out |
|---|---|---|
| Outlook gives the email as a file (Mailbox 1.14) of at most 1,500,000 bytes | The whole email as it arrived, with its headers and attached files | Nothing |
| The file is larger | The headers and the email's page (HTML) as Outlook gives them, or its words when there is no page, without the attached files | The email is very large, and its files and pictures weren't looked at |
| Outlook is older, or doesn't give the file | The same | Outlook only gave the words |
| Outlook doesn't give the headers either, as on phones | The sender, the subject and the page or the words | Outlook only gave a part of the email |

An email in Outlook has one body, and Outlook gives all of it as a page, so only one of the two is sent. The server puts the email together (`threadline/outlook_addin.py`) and reads it the way it reads every other email, so the same headers and words mean the same as on the website. The headers stay as Outlook gave them, and the words are written the way those headers say. Two things can be missing: the attached files, and the separate text that some emails carry for programs that can't show a page.

The pane never puts the email on the page, so nothing in it can load or run. No other website can ask for a check, and the server only answers while the button is on.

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

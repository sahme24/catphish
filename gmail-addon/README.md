# "Check this email" inside Gmail (trial)

A Google Workspace add-on. It puts one button under an open email, on a computer and in the Gmail app on a phone. It isn't published, and the server side is off unless `CATPHISH_GMAIL_CLIENT_ID` is set.

- `Check.gs`: what each tap does.
- `Cards.gs`: the cards and their words.
- `appsscript.json`: Google's settings file, with the permissions.

Opening an email reads nothing and sends nothing. After the tap, that one email goes to `https://catphishai.com/api/gmail/check`. The script stores nothing and logs nothing.

A very large email goes without its attached files, and the card says so.

A check that takes long answers later: the card gets a **Show the answer** button. The answer waits in the server's memory for a few minutes and nowhere else. If the server restarts in that time, the answer is gone, the card says so, and that check still counts.

## Permissions, and why each one

| Permission | Why |
|---|---|
| `gmail.addons.execute` | To appear inside Gmail at all. |
| `gmail.addons.current.message.action` | To read the open email, only after the person taps. It can't read the mailbox or any other email, and it can't send or delete anything. |
| `script.external_request` | To send that email to CatPhish. The settings file allows only the address above. |
| `openid` | So Google signs a note saying which account number is asking. It carries no name and no email address. The server uses it to count free checks. |

Google lists the second one as a non-sensitive permission: [Gmail scopes](https://developers.google.com/workspace/gmail/api/auth/scopes).

## Tests

`tests/test_gmail_button.py` runs these files in Node against a stand-in for Google (`tests/gmail_addon/standin.js`) and checks every card. `tests/test_gmail_addon.py` covers the server.

```bash
python -m pytest -q tests/test_gmail_button.py tests/test_gmail_addon.py
```

## Putting it in one Google account

1. On a computer, make a new project at [script.google.com](https://script.google.com). In Project Settings, turn on **Show "appsscript.json" manifest file in editor**.
2. Copy the three files in.
3. Run `showClientId` once and allow the permissions. Put the name it prints in `CATPHISH_GMAIL_CLIENT_ID` on the server.
4. Choose **Deploy**, **Test deployments**, **Install**, **Done**.

To remove it, choose **Uninstall** in the same place. To turn it off for everyone, unset the setting.

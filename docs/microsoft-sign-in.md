# Microsoft sign-in

CatPhish can offer **Sign in with Microsoft** under **Continue with Google**. It
works for personal Microsoft accounts (Outlook.com, Hotmail, Xbox) and for work
or school accounts. The button stays hidden, and `/auth/microsoft` stays off,
until `MICROSOFT_CLIENT_ID` and `MICROSOFT_CLIENT_SECRET` are both set.

Registering the app is free. You need no paid Azure plan.

## 1. Register the app in Microsoft Entra

1. Sign in to the [Microsoft Entra admin center](https://entra.microsoft.com)
   with the account that will own the app. If it says the account has no
   directory, create a free Azure account first. That makes one.
2. Go to **Entra ID > App registrations > New registration**.
3. **Name:** `CatPhish`. People see this name when they sign in.
4. **Supported account types:** choose **Accounts in any organizational
   directory (Any Microsoft Entra ID tenant - Multitenant) and personal
   Microsoft accounts (e.g. Skype, Xbox)**. Any other choice locks out either
   personal or work and school accounts.
5. **Redirect URI:** platform **Web**, value
   `https://catphishai.com/auth/microsoft/callback`
   (the same pattern as Google's `https://catphishai.com/auth/google/callback`).
   For local testing, also add `http://localhost:8000/auth/microsoft/callback`
   under **Authentication** later. Microsoft allows `http` only for `localhost`.
6. Select **Register**. On the app's **Overview** page, copy the
   **Application (client) ID**. That is `MICROSOFT_CLIENT_ID`.

## 2. Make a client secret

1. In the app, open **Certificates & secrets > Client secrets > New client secret**.
2. **Description:** `catphish server`. **Expires:** 12 months is a good default.
   Microsoft allows at most 24 months. Put a reminder in your calendar two
   weeks before it expires: when it does, Microsoft sign-in stops working
   (Google sign-in is unaffected).
3. Select **Add**, then copy the **Value** column right away. Microsoft shows it
   once. Don't copy the **Secret ID**, which is a different thing. The value is
   `MICROSOFT_CLIENT_SECRET`.

To rotate it later: add a second secret, put its value on the server, restart,
check sign-in works, then delete the old secret.

## 3. Keep permissions to sign-in only

1. Open **API permissions**. A new app lists **Microsoft Graph > User.Read**.
   CatPhish never calls Graph, so select it and choose **Remove permission**.
2. Don't add anything else. CatPhish asks only for `openid profile email`:
   no mailbox, no files, no `offline_access`.

## 4. Put the values on the server

On the server, add two lines to the `.env` in the repo root (the same file
that holds `GOOGLE_CLIENT_ID`; Compose reads it from `deploy/`):

```bash
cd ~/catphish
nano .env          # add the two lines below, save
chmod 600 .env
```

```
MICROSOFT_CLIENT_ID=00000000-0000-0000-0000-000000000000
MICROSOFT_CLIENT_SECRET=the-secret-value
```

Then restart the app:

```bash
cd ~/catphish/deploy
docker compose --env-file ../.env up -d
```

The callback is built from `OAUTH_REDIRECT_URL`'s site, so with
`OAUTH_REDIRECT_URL=https://catphishai.com/auth/google/callback` it is already
`https://catphishai.com/auth/microsoft/callback`. Set `MICROSOFT_REDIRECT_URL`
only if you need a different one, and register that exact value in step 1.

## 5. Check it

1. Open `https://catphishai.com/login`. **Sign in with Microsoft** should show
   under **Continue with Google**.
2. Sign in once with a personal account and once with a work or school account.
3. If it fails, the server log says why in a few words
   (`docker compose --env-file ../.env logs app --tail 50`, look for
   `Microsoft sign-in refused`). It never logs codes or tokens.

## What people see

- Microsoft shows a consent screen naming CatPhish and asking to sign you in
  and read your basic profile. The app is marked **unverified** until it gets
  Microsoft publisher verification (that needs a Microsoft AI Cloud Partner
  Program account). Sign-in still works without it.
- Some workplaces and schools don't let staff approve new apps. Those people
  see "Need admin approval" and can use Google sign-in instead, or ask their IT
  team to approve CatPhish.

## How accounts work

- A Microsoft account is found by its tenant ID and object ID only, never by
  email. A work or school email can be unverified or changed by that
  organization's admin, so matching on it would let one organization sign in
  as someone else.
- So the same person signing in with Google and with Microsoft gets **two
  separate accounts**, each with its own history. There is no linking yet.
- A Microsoft account's email is shown on the account pages and used as the
  reply address for support tickets, marked as not verified. It never makes
  anyone the owner: `REPORTIT_ADMIN_EMAILS` only matches Google accounts.

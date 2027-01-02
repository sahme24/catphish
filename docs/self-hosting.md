# Self-hosting CatPhish

## Run it locally

```bash
git clone https://github.com/sahme24/catphish
cd catphish
pip install -r requirements.txt
cp .env.example .env
uvicorn app:app         # then open http://127.0.0.1:8000
```

Everything in `.env` is optional except Google sign-in. [`.env.example`](../.env.example) documents every setting but one for developers: `REPORTIT_API_DOCS=on` lists the API at `/openapi.json`, `/docs` and `/redoc`.

## Google sign-in

Sign-in is through Google, or Microsoft when it's set up, so CatPhish never stores a password.

1. Open [Google Cloud credentials](https://console.cloud.google.com/apis/credentials) and choose **Create credentials → OAuth client ID → Web application**. No billing account is needed.
2. Add these **Authorized redirect URIs**. Google treats `localhost` and `127.0.0.1` as different, so add both, plus your public URL once deployed:
   - `http://127.0.0.1:8000/auth/google/callback`
   - `http://localhost:8000/auth/google/callback`
3. Put the client ID and secret in `.env`:

```
GOOGLE_CLIENT_ID=...apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=...
```

Behind a reverse proxy or a custom domain, also set `OAUTH_REDIRECT_URL`.

## Email sign-in (optional)

With the `REPORTIT_SMTP_*` settings filled in (the same ones support tickets use), the sign-in page also offers **Continue with email**: people type their address and get a link that signs them in once, within 15 minutes. It suits Outlook, Hotmail, Yahoo and other addresses without a Google account. There is no password, and the account is made the first time a link is used. Someone who later signs in with Google using the same address lands on the same account, with the same history.

Links point to `REPORTIT_PUBLIC_URL`, or to the site in `OAUTH_REDIRECT_URL`. On a public server with neither, email sign-in stays off, so a link is never built from a request's own Host header. Each address gets at most 3 links an hour from one network and 6 from everywhere, each network 10 an hour and 30 a day, and the whole site `REPORTIT_EMAIL_SIGNIN_DAILY_CAP` a day (default 300, under Gmail's daily sending limit). Behind a reverse proxy, set `REPORTIT_TRUST_PROXY=on` so these limits see each visitor's own network rather than the proxy's.

## Microsoft sign-in (optional)

Set `MICROSOFT_CLIENT_ID` and `MICROSOFT_CLIENT_SECRET` to add **Sign in with Microsoft** for personal and work or school accounts. [Microsoft sign-in](./microsoft-sign-in.md) walks through the free app registration.

## The button inside Gmail (trial, optional)

Set `CATPHISH_GMAIL_CLIENT_ID` to let the add-on in [`gmail-addon/`](../gmail-addon/README.md) ask this server to check an open email. Without it, the button's two addresses don't exist. Checks from Gmail count per Google account, like a guest's, and are never saved. The add-on's two web addresses, in `Check.gs` and `appsscript.json`, must name your own server.

## The button in Outlook (trial, optional)

Set `CATPHISH_OUTLOOK_BUTTON=on` to serve the add-in in [`outlook-addin/`](../outlook-addin/README.md), which puts **Check this email** on an open email in Outlook. Without it, every address under `/outlook/` answers 404. The add-in reads one email, only after the tap, and sends it to `/outlook/check` as a guest's check, so nothing is saved. Outlook needs HTTPS, and every address in `manifest.xml` must name your own server.

## AI analyst

With an [Anthropic API key](https://platform.claude.com) in `.env`, guest scans and each account's daily AI scans can get an AI review that weighs the evidence and sets the verdict. The AI sees a filtered excerpt and findings with links reduced to domains; it never visits anything.

```
ANTHROPIC_API_KEY=sk-ant-...
# REPORTIT_AI_MODEL=claude-haiku-5-5    # default
# REPORTIT_AI_EFFORT=medium             # low | medium | high
# REPORTIT_AGENT_MODEL=claude-haiku-5-5 # deep investigations
# REPORTIT_AI_DAILY_LIMIT=10            # AI scans per account per UTC day
# REPORTIT_ANON_DAILY_LIMIT=3           # guest scans per IP per UTC day
# REPORTIT_GUEST_AI_DAILY_CAP=200       # guest AI calls per UTC day, 0 for basic only
```

**Second opinion on close calls (off by default).** Set `REPORTIT_AI_ESCALATE_MODEL` (for example `claude-sonnet-5-6`; `anthropic/claude-sonnet-5.6` is read the same way) and a review whose first answer is a close call gets one more look from that model, with the same instructions and the same excerpt, and its answer is used instead. A close call is a score from `REPORTIT_AI_ESCALATE_MIN` to `REPORTIT_AI_ESCALATE_MAX` (25 and 65 by default), LOW confidence, or a clean answer where the rules alone say malicious. Clear answers are never sent again. It runs at most once per review, only on your key (never on a person's own key), with no retry and no backup model, and waits `REPORTIT_AI_ESCALATE_TIMEOUT` seconds in total (20 by default, 40 at most). A guest's second opinion counts against `REPORTIT_GUEST_AI_DAILY_CAP` and is skipped when no call is left. A model name with anything but letters, digits and `. _ : / -` turns it off. If it fails, times out or gives a malformed answer, the first answer stands. The usage log shows each one as `use=escalate`, and the opinion's `escalation` field (kept inside the server, never sent to the browser) says whether it ran, the model, the first score and how it ended. Each one is a second paid call: try it on tools/evals before turning it on.

Without a key, scans still run every other check. A message with no warning signs then gets "Nothing found by our checks", which says the AI review didn't run.

Signed-in users can also bring their own Claude, OpenAI or Google key, from the "Bring your own API key" box on the scanner. The provider is read from the prefix. It's kept in their browser only and sent with each of their scans (the `X-Anthropic-Key` header over HTTP, or the first WebSocket message, for every kind of key). That scan's AI review then runs on their key instead of yours and doesn't count against `REPORTIT_AI_DAILY_LIMIT`. A Claude key also runs deep investigations, outside `REPORTIT_DEEP_DAILY_LIMIT`; the investigator is Claude-only, so with any other key an investigation uses your key and the normal allowance. An OpenAI or Google key runs the model named in `userkey.DIRECT_MODELS` (the Google one needs a key with billing on). OpenRouter keys (`sk-or-`) still work but are not advertised on the site: one runs one of a short allowlist of models (`userkey.MODELS` in [`threadline/userkey.py`](../threadline/userkey.py)), chosen with the optional `X-AI-Model` header; any other model is refused. Every model's answer goes through the same checks and score floor. If the provider rejects their key, or says it has no credits, the scan finishes without AI; your key is never used as a fallback. Guests can't use a key. This works even when `ANTHROPIC_API_KEY` is empty. If you run a reverse proxy other than the bundled Caddy, make sure its access log doesn't record the `X-Anthropic-Key` header (the bundled [Caddyfile](../deploy/Caddyfile) drops it, and `X-AI-Model` too).

## Threat-intel keys

Each provider switches on when its key is present, and every lookup fails soft, so a dead API never breaks a scan. RDAP domain-age checks need no key.

```
VT_API_KEY=                # virustotal.com, free tier
ABUSEIPDB_API_KEY=         # abuseipdb.com, free tier
URLHAUS_API_KEY=           # auth.abuse.ch, free
HYBRID_ANALYSIS_API_KEY=   # hybrid-analysis.com, attachment hash lookups
```

## Saved scam lists

The server downloads three public scam lists in the background and checks links against its own copies. No key is needed, and no link leaves your server for this. The first download starts about 15 seconds after the server does. [How it works](how-it-works.md#scam-lists-and-credits) explains the lists, their licences and how a match counts.

The copies take about 13 MB of disk, in `scam-list-*.db` files next to the main database, and add about 11 MB of memory. They don't need a backup, because the server downloads them again. Expect about 25 MB of downloads the first day and up to 55 MB on a day when every list changes.

```
# REPORTIT_SCAM_LISTS=off   # no downloads and no lookups in these lists
```

The lists' own terms apply to you too. Read them before you use CatPhish commercially.

## OCR for screenshots and image-only phish

Scammers often put the whole lure in a picture so text filters see nothing. With [Tesseract](https://github.com/tesseract-ocr/tesseract) installed, CatPhish reads attached images and uploaded screenshots and checks the hidden text. The Docker image already includes it.

```bash
sudo apt install tesseract-ocr   # Debian / Ubuntu
brew install tesseract           # macOS
choco install tesseract          # Windows
```

Without Tesseract, scans still work. Cases with images note that the image text wasn't checked.

## Link sandbox

The [VM Compose deployment](../deploy/README.md#verify-browser-isolation) runs Chromium in a dedicated worker. The standalone web image and local Python server skip browser checks unless connected to that worker. Set `REPORTIT_SANDBOX=off` to disable browser checks explicitly. The separate HTTP redirect tracer uses checked public addresses and can be disabled with `REPORTIT_REDIRECTS=off`.

### Visit settings

An email's links open as a desktop browser would and a text's links as a phone would. When time allows, a link can get a second visit as the other one. `REPORTIT_CLOAKING_MAX_URLS` sets how many links per scan can get one (2 by default), and `REPORTIT_CLOAKING=off` turns second visits off.

`REPORTIT_SANDBOX_PROXY_URL`, with `REPORTIT_SANDBOX_PROXY_USER` and `REPORTIT_SANDBOX_PROXY_PASS` if it needs a login, sends the redirect tracer's visits out through an HTTP or HTTPS proxy, so they come from that address instead of your server's. These settings are for running CatPhish without the separate browser worker.

## Docker

```bash
docker build -t catphish .
docker run -p 8080:8080 -v catphish-data:/data --env-file .env catphish
```

Keep `/data` on a volume: it holds the SQLite database, and without the volume a rebuild wipes every account.

For a real deployment with HTTPS, [deploy/README.md](../deploy/README.md) runs the app behind Caddy with Docker Compose. Pushes to `main` deploy automatically through [`.github/workflows/deploy.yml`](../.github/workflows/deploy.yml) once the `VM_HOST`, `VM_USER` (your login name) and `VM_SSH_KEY` secrets are set.

## Checks before you push

```bash
pip install -r requirements-dev.txt
ruff check . && pytest
```

CI runs the same checks, plus secret scanning, Semgrep, pip-audit, Trivy and CodeQL. Pushes to `main` also publish a signed container image.

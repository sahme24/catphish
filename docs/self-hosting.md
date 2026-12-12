# Self-hosting CatPhish

## Run it locally

```bash
git clone https://github.com/sahme24/catphish
cd catphish
pip install -r requirements.txt
cp .env.example .env
uvicorn app:app         # then open http://127.0.0.1:8000
```

Everything in `.env` is optional except Google sign-in. [`.env.example`](../.env.example) documents every setting.

## Google sign-in

Sign-in is Google only, so CatPhish never stores a password.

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

## AI analyst

With an [Anthropic API key](https://platform.claude.com) in `.env`, signed-in scans get an AI review that weighs the evidence and sets the verdict. The AI only sees scan results with links defanged; it never visits anything.

```
ANTHROPIC_API_KEY=sk-ant-...
# REPORTIT_AI_MODEL=claude-sonnet-5-5   # default
# REPORTIT_AI_EFFORT=high               # low | medium | high
# REPORTIT_AI_DAILY_LIMIT=3             # AI reviews per user, rolling 24h
# REPORTIT_ANON_DAILY_LIMIT=2           # guest scans per IP, rolling 24h
```

Without a key, scans still run every check; they just skip the AI review.

Signed-in users can also bring their own Anthropic API key, from the "Use your own Anthropic API key" box on the scanner. It's kept in their browser only and sent with each of their scans (the `X-Anthropic-Key` header over HTTP, or the first WebSocket message). That scan's AI review and deep investigation then run on their key instead of yours and don't count against `REPORTIT_AI_DAILY_LIMIT` or `REPORTIT_DEEP_DAILY_LIMIT`. If Anthropic rejects their key, the scan finishes without AI; your key is never used as a fallback. Guests can't use a key. This works even when `ANTHROPIC_API_KEY` is empty. If you run a reverse proxy other than the bundled Caddy, make sure its access log doesn't record the `X-Anthropic-Key` header (the bundled [Caddyfile](../deploy/Caddyfile) drops it).

## Threat-intel keys

Each provider switches on when its key is present, and every lookup fails soft, so a dead API never breaks a scan. RDAP domain-age checks need no key.

```
VT_API_KEY=                # virustotal.com, free tier
ABUSEIPDB_API_KEY=         # abuseipdb.com, free tier
URLHAUS_API_KEY=           # auth.abuse.ch, free
HYBRID_ANALYSIS_API_KEY=   # hybrid-analysis.com, attachment hash lookups
```

## OCR for screenshots and image-only phish

Scammers often put the whole lure in a picture so text filters see nothing. With [Tesseract](https://github.com/tesseract-ocr/tesseract) installed, CatPhish reads attached images and uploaded screenshots and checks the hidden text. The Docker image already includes it.

```bash
sudo apt install tesseract-ocr   # Debian / Ubuntu
brew install tesseract           # macOS
choco install tesseract          # Windows
```

Without Tesseract, scans still work. Cases with images note that the image text wasn't checked.

## Link sandbox

The sandbox opens links in headless Chromium on the server and needs about 1 GB of RAM on its own, so give the host at least 2 GB. The Docker image installs the browser by default. On a small host, build with `--build-arg INSTALL_BROWSER=false` and set `REPORTIT_SANDBOX=off`. Every other check keeps running.

### Cloaking resistance

Phishing kits often "cloak": they show the real sign-in page only to people who look like victims and send scanners to google.com, a 404 or a blank page. The sandbox works against this in three ways:

- **Visit profiles.** Links from a text message are opened as an iPhone running Safari, and links from an email as desktop Chrome arriving from webmail. The User-Agent, screen size, touch support, language and time zone are consistent with each other, and the obvious headless tells (`HeadlessChrome`, `navigator.webdriver`) are removed. If you use a proxy in another country, set `REPORTIT_SANDBOX_LOCALE` (for example `en-GB`) and `REPORTIT_SANDBOX_TIMEZONE` (for example `Europe/London`) to match it.
- **A second look.** When the time budget has room left after the first pass, up to `REPORTIT_CLOAKING_MAX_URLS` links (default 2) are opened again as a different visitor, one at a time in the same browser. If one visit sees a sign-in form and the other a decoy, the scan gets a "Cloaking" finding. It never runs a second browser and never extends `REPORTIT_SANDBOX_BUDGET_S`. Set `REPORTIT_CLOAKING=off` to turn it off.
- **An optional residential proxy.** Many kits block cloud and data-centre addresses, which is where this server lives. With a proxy configured, the first visit and the redirect tracer go out through a home internet connection, and the second look goes direct from the server, so the two can be compared.

| Variable | What it does |
| --- | --- |
| `REPORTIT_SANDBOX_PROXY_URL` | `http://host:port` or `https://host:port` of the proxy. Off when unset. SOCKS isn't supported. |
| `REPORTIT_SANDBOX_PROXY_USER` | Proxy username, if it needs one. |
| `REPORTIT_SANDBOX_PROXY_PASS` | Proxy password, if it needs one. |

Before you turn the proxy on:

- **Choose a provider that sources its residential IPs ethically**, from people who knowingly agreed to share their connection and are paid for it, not from apps or browser extensions that enrol users without clear consent. Your scans are traffic through someone's home connection.
- **It costs money.** Residential proxies are billed per GB. A scan's pages are small, but a busy instance adds up, so set a spending cap with the provider.
- **The provider sees the links you open**, so mention it in your privacy policy (the bundled one already does).
- **The credentials are a secret.** Keep them in `.env` or your secret store, never in the repository. CatPhish masks them in logs, errors, reports and the AI prompt.

The private-address guard still applies. Every hostname, including each redirect and each request the page makes, is resolved and checked on the server before anything is handed to the proxy. With a proxy, a host that can't be resolved on the server is refused as well, because the proxy would resolve it on its own side.

## Docker

```bash
docker build -t catphish .
docker run -p 8080:8080 -v catphish-data:/data --env-file .env catphish
```

Keep `/data` on a volume: it holds the SQLite database, and without the volume a rebuild wipes every account.

For a real deployment with HTTPS, [deploy/README.md](../deploy/README.md) runs the app behind Caddy with Docker Compose. That's how the public instance runs, on an Azure VM. Pushes to `main` deploy automatically through [`.github/workflows/deploy.yml`](../.github/workflows/deploy.yml) once the `VM_HOST` and `VM_SSH_KEY` secrets are set.

## Checks before you push

```bash
pip install -r requirements-dev.txt
ruff check . && pytest
```

CI runs the same checks, plus secret scanning, Semgrep, pip-audit, Trivy and CodeQL. Pushes to `main` also publish a signed container image.

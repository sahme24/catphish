# Security

To report a vulnerability privately, follow [.github/SECURITY.md](.github/SECURITY.md). Don't open a public issue or PR with exploit details, real credentials, or a live phishing link.

The rest of this file describes CatPhish's trust boundaries for maintainers, contributors and security reviewers.

## Trust model in one paragraph

CatPhish is a hosted FastAPI app that reads untrusted messages on behalf of people who suspect they're being attacked. Every message, link, attachment, image and landing page it touches is hostile input. The app runs in a container behind Caddy, which terminates TLS and is the only thing that can reach it. Message bodies are analysed in memory and discarded: SQLite (`/data/threadline.db`) keeps verdicts, senders, subjects and defanged indicators, never the message. Sign-in is Google OAuth only, so there are no passwords to store or leak, and the session is an HttpOnly, SameSite=Lax cookie. Links are never opened in the user's browser. Signed-in scans may open them in a locked-down headless Chromium on the server that refuses private, loopback and link-local addresses. The Compose deployment gives Chromium its own sandbox and a dedicated worker without the database, application credentials or external network interfaces. A separate gateway restricts connections to public addresses on TCP ports 80 and 443. The AI review gets a filtered excerpt, findings and domains without screenshots. Deep investigation selects links by ID. Redaction can miss private information. The optional deep investigation agent has three read-only tools, may only investigate domains already in the case, and is capped at 8 tool calls. A signed-in user may bring their own Claude or OpenRouter key: it lives only in their browser, rides along with each of their requests, is used for that request's AI calls instead of the server's key, and is never stored or logged.

## Principals

| Principal | How it connects | What it may do |
| --- | --- | --- |
| Guest | HTTPS, no session | 3 scans per UTC day, keyed by a SHA-256 hash of the client IP (cleared after 48 hours). Scans can include AI review and sandbox link visits, as far as the text that client showed the guest covers them: all 3 on the website and in extension 1.7.1 or later, the first of the day in extension 1.6 and 1.7.0, none in older versions. No history. Can't use an own Claude or OpenRouter key: a request that carries one gets a 401 before any quota is spent. |
| Signed-in user | Google OAuth, session cookie | Scans with AI review and the link sandbox, within per-user daily limits. Reads only their own case history. |
| A user's own Claude or OpenRouter key (optional) | `X-Anthropic-Key` header (plus optional `X-AI-Model` for OpenRouter) on `/api/scan`, `/api/scan/image` and `/api/explain`; the `anthropic_key` (and `ai_model`) field of the first message on `/ws/scan` and `/ws/investigate` (browsers can't set WebSocket headers). Signed-in users only. | Replaces the server's key for that one request's AI review (and, for a Claude key, deep investigation), and that request skips the daily AI and deep-investigation limits, since the user pays. An OpenRouter key is ignored by deep investigation, which then runs on the server's key and allowance. Checked for shape (`sk-ant-` or `sk-or-` plus 20-200 URL-safe characters) before use; a bad one gets a 400 that doesn't repeat it. An OpenRouter model outside the server's allowlist gets a 400. OpenRouter answers go through the same `ai.parse_opinion` checks and `ai.apply_opinion` floor as Claude's. If the provider rejects it (401/403) or OpenRouter reports no credits (402), the scan finishes on the built-in checks with a plain-English message, and the server's key is never tried instead. Kept in the browser's localStorage per account, never in the database, logs, reports or exports, and only sent from a secure context (HTTPS or localhost). localStorage is readable by any script on the page, so a script-injection bug (item 1 below) would also expose a stored key. |
| Chrome extension | `credentials: "include"` to the production host only (`host_permissions`) | After affirmative consent, sends a selected message excerpt and indicators or submitted text to `/api/scan`. The toolbar can withdraw consent and clear session results. |
| Forward-to-scan mail relay | `POST /api/inbound/email` with the `X-Inbound-Secret` header | Submits forwarded mail for scanning. The route returns 503 until `INBOUND_SHARED_SECRET` is set, and has its own hourly limit. |
| Message content (email, text, image, attachment) | Pasted, uploaded or forwarded | Untrusted data. Parsed, never executed. Attachments are hashed and inspected, never run. Rendered in the UI as escaped text only. |
| Landing pages | Opened by the sandbox browser | Untrusted remote content. Isolated in a headless browser with no access to the app's cookies, and blocked from private network ranges at every redirect, request and WebSocket. The browser's profile (User-Agent, screen, language) only changes what the page sees, never what it may reach. |
| Browser egress | Private Unix socket from the browser worker to a dedicated gateway | The gateway checks all resolved addresses, rejects private and special destinations, and connects to a checked numeric IP. The production stack disables third-party proxies. |
| AI model output | Text returned to the server | Advisory. Shown as escaped text. Can't change limits, accounts or stored data. Can raise the score freely but lower it by at most one verdict band and 50 points, and not at all when there is hard evidence (a malware or URLhaus hit, cloaking, or text in the message aimed at the AI). Enforced in code by `ai.score_floor`, not by the prompt. |
| Deep investigation agent | Started by a signed-in user pressing **Investigate deeper**, within its own daily limit | Three read-only tools (redirect trace, sandbox visit, domain age) on domains that appear in the case or that its links were seen to reach. At most 8 tool calls. No shell, files, database or free web access. Tool results are treated as evidence, never instructions. |
| Ratings (feedback) | `POST /api/feedback`, guest or signed in | Logged for analytics. Only a signed-in account's rating of its own scan, with an unambiguous answer, becomes a confirmed label. The "Repeat offender" finding counts distinct accounts that confirmed a phish, never the scanner's own verdicts, and never applies to well-known brands' real domains. Guest ratings never affect scores. |
| Threat-intel APIs (VirusTotal, AbuseIPDB, URLhaus, RDAP, Hybrid Analysis) | Outbound HTTPS from the server | Receive indicators only: domains, IPs, URLs and file hashes, never the message. |

## What counts as a real vulnerability

1. **Message content executing.** Script, HTML or CSS from a scanned message, attachment, OCR result, landing page or AI response running in a CatPhish page or the extension.
2. **Sandbox escape or SSRF.** The sandbox, the redirect tracer or any reputation lookup reaching a private, loopback, link-local or cloud-metadata address, including through a redirect or DNS rebinding.
3. **Stored message bodies.** Any message body, full attachment or un-defanged live link written to the database, logs or exports.
4. **Account or case exposure.** Reading or changing another user's cases, sessions or profile, or getting admin data without the admin flag.
5. **Rating poisoning.** Making a sender or domain a "Repeat offender" without distinct signed-in accounts confirming it, counting one account more than once, using guest ratings to change scores, or marking a well-known brand's real domain.
6. **Agent breaking its leash.** A message persuading the deep investigation agent to visit a domain that isn't in the case, exceed its tool limit, or act on instructions found in a page or tool result.
7. **Limit bypass at scale.** Getting sandbox runs without signing in or exceeding daily AI or sandbox limits, for example by spoofing `X-Forwarded-For` while `REPORTIT_TRUST_PROXY` is off.
8. **Credential leakage.** API keys, the OAuth client secret, the inbound secret, the sandbox proxy credentials or session tokens reaching the browser, logs, error messages, findings, reports or the AI prompt. For a user's own Claude or OpenRouter key: it reaching the database, any log (app, uvicorn or Caddy), an error message, a case, a report or an export; being used for any request other than the one that carried it; or the server's key being used for a request that carried one.
9. **Inbound abuse.** Submitting to `/api/inbound/email` without the shared secret.
10. **Unsafe advice.** A malicious message that reliably comes back **likely clean** because of a parser bug, rather than a judgement call. Report those as wrong verdicts, and as security issues if you found a systematic bypass.

## Intended behaviour (not vulnerabilities)

- **A verdict you disagree with.** Scoring is a judgement. Use the [wrong-verdict form](.github/ISSUE_TEMPLATE/wrong_verdict.yml) unless you've found a systematic bypass.
- **Reputation lookups.** Domains, IPs, URLs and hashes from a message go to the third parties listed in the privacy policy. That's how reputation checks work.
- **The sandbox visiting a link.** On AI scans this is the feature. The link is opened from the server, never from the user's browser.
- **Guest limits being per IP.** People behind a shared IP share the guest allowance.
- **Shared capacity.** One Uvicorn process admits at most two active jobs and one per account or guest IP, 30 starts per minute overall and 10 per caller by default. Restarts reset these short windows. Server-paid AI reservations are atomic in SQLite, including failed attempts. In 24 hours, defaults allow 100 signed-in reviews including retries and 10 investigations across the site. Guest AI has a separate cap of 200 attempts per UTC day. User-provided keys skip paid budgets only. Set separate provider spending limits because token costs vary.
- **Private contact requests.** Signed-in users can request support or deletion for their own account. Deletion needs a typed confirmation. The ticket is saved, shown in the admin dashboard and emailed to the configured support inbox, never to an address from the request. Resolving a ticket removes it but does not delete the account.
- **Filtered links.** Basic scans perform reputation checks without contacting link destinations. Selected links go to URLhaus without queries or fragments. AI scans can visit selected links, for guests and accounts, and skip recognizable private actions. These rules cannot identify every personalized URL.
- **Different browser profiles.** The scanner can compare desktop and mobile results. Both profiles use the same network restrictions.

## Where enforcement lives

- **Sign-in, sessions, limits and routes:** [`app.py`](app.py)
- **IP hashing, guest quota and 48-hour cleanup:** [`threadline/db.py`](threadline/db.py)
- **Browser isolation and egress** are defined in [Compose](deploy/docker-compose.yml), the [browser worker](threadline/browser_worker.py) and the [gateway](threadline/egress.py). See [isolation tests](tests/test_browser_isolation.py) and the [deployment smoke test](deploy/README.md#verify-browser-isolation).
- **Redirect tracing without visiting private ranges:** [`threadline/redirects.py`](threadline/redirects.py)
- **Proxy settings and credential masking:** [`threadline/proxy.py`](threadline/proxy.py) (`load`, `redact`), tested in [`tests/test_cloaking.py`](tests/test_cloaking.py)
- **Visit profiles (User-Agent, screen, language, headless tells):** [`threadline/profiles.py`](threadline/profiles.py)
- **Cloaking comparison and the second visit's time budget:** [`threadline/cloaking.py`](threadline/cloaking.py), [`app.py`](app.py) (`_visit_plan`, `_second_look`)
- **Deep investigation tool allowlist and call limit:** [`threadline/agent.py`](threadline/agent.py)
- **A user's own Claude or OpenRouter key (shape check, masking, log redaction, model allowlist):** [`threadline/userkey.py`](threadline/userkey.py) and [`threadline/openrouter.py`](threadline/openrouter.py), used by [`app.py`](app.py) (`_http_user_key`, `_ws_user_key`, `_ai_opinion`), tested in [`tests/test_userkey.py`](tests/test_userkey.py). Caddy drops the `X-Anthropic-Key` and `X-AI-Model` headers from its access log ([`deploy/Caddyfile`](deploy/Caddyfile)). Any error tracker added later must scrub that header too.
- **Defanging in reports and AI input:** [`threadline/report.py`](threadline/report.py), [`threadline/ai.py`](threadline/ai.py)
- **Forward-to-scan secret and hourly limit:** [`threadline/inbound.py`](threadline/inbound.py)
- **TLS, headers and the only public entry point:** [`deploy/Caddyfile`](deploy/Caddyfile), [`deploy/docker-compose.yml`](deploy/docker-compose.yml)
- **Extension permissions:** [`extension/manifest.json`](extension/manifest.json)
- **Supply chain:** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (gitleaks, Semgrep, pip-audit, Trivy, cosign-signed image), [`.github/workflows/codeql.yml`](.github/workflows/codeql.yml), [`.github/workflows/dast.yml`](.github/workflows/dast.yml) (ZAP against the live site)

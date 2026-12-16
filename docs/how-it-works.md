# How CatPhish works

[Explore the interactive architecture](https://catphishai.com/architecture) or [open its source](../static/architecture.html).

The Chrome and Brave extension checks visible text locally for requests involving payments or credentials, mismatched link labels and visible form structure. Those notes give context alongside the server score. Opening an email alone does not trigger a scan. The inbox view cannot verify original authentication headers. Use the full email source for those checks.

## 1. Gather the evidence

The investigation engine lives in the `threadline/` package. Available checks depend on the input, consent and service configuration.

| Category | What's checked |
| --- | --- |
| Authentication | SPF, DKIM and DMARC results, and the real sender IP recovered from the `Received` chain |
| Spoofing | Reply-To and Return-Path mismatches, display names claiming a brand, company names on free mail accounts |
| Links | Look-alike domains (`0ffice365`, `paypa1`, `rnicrosoft`), punycode, `@` tricks, high-abuse TLDs, shorteners, link text that doesn't match the real address, links to bare IP addresses |
| Attachments | Executable and macro-capable file types, and a SHA-256 hash for every file |
| Wording | Urgency, requests for credentials and claims of authority in 10 languages: English, French, Spanish, Portuguese, Italian, German, Arabic, Russian, Hindi and Chinese. A message in another language is marked as not covered instead of being judged as English |
| Reputation | Domain age through RDAP (no key needed), VirusTotal, AbuseIPDB and URLhaus |
| History | Senders and domains that already showed up in earlier cases |
| Texts (smishing) | Brand lures pointing at unofficial domains, gateway or full-number senders, pressure language, and every link check above |
| Images (OCR) | Links and pressure language hidden in attached or inline images, or in an uploaded screenshot, read with Tesseract and run through the same checks |

Signed-in and first eligible guest scans can include two more steps.

- **Link sandbox.** A locked-down headless browser on the server follows the link, records the redirect chain and takes a screenshot of where it lands. It refuses private and internal addresses, so a link can't be used to probe the server's network.
- **AI review.** The AI sees filtered text and findings with links reduced to domains, and forms its own verdict on the evidence. It can always raise the risk. It can lower it by at most one step (high risk to unusual, never straight to no strong signals), and not at all when there's hard proof: a malware or URLhaus hit, a page caught hiding from scanners, or text in the message written to instruct an AI checker. That last one is caught by plain code before the AI reads anything, so a scam can't talk its way to a reassuring result.

## 2. Weigh it

Each finding adds to a 0–100 risk score, which maps to one of three verdicts: **No strong signals found**, **Looks unusual — verify another way** or **High risk — do not interact**. CatPhish never calls a message "clean", and every verdict comes with a safe way to check it. On a signed-in scan, the AI's verdict on the evidence becomes the case's single verdict, with a plain-English explanation. The heuristic score is one more piece of evidence it weighs. There is never a second badge that disagrees with the first.

**No strong signals found** means the score was low on the checks that ran. It never means a message is guaranteed safe.

## 3. Tell you what to do

Every result carries an action plan for the kind of scam the message looks like (bank, parcel, tax, invoice, password, job offer, family emergency, crypto, or a general plan): what it wants you to do, what to do in the next five minutes, what not to do, what to do if you already clicked, and who to contact. The plans are fixed, reviewed text in `threadline/playbooks.py`; the AI can only pick which one applies, never write the steps. Below that are steps for this message, such as how to report it. Cases can be exported as Markdown or JSON.

## Limits

| | Guest | Signed in (Google) |
| --- | --- | --- |
| Scans | 3 per network a day | 3 free AI reviews a day |
| Link sandbox screenshots | First eligible web or extension scan | Yes |
| AI review | First eligible web or extension scan when available | Yes |
| Case history | No | Yes |

Scan limits reset at midnight UTC. A guest AI review counts toward the daily three if you sign in from that browser the same day.

Extension 1.6 requests a fresh decision before sending data. Guests on older releases keep basic checks. Quick Check on iPhone extracts text on the device and requests a limited server scan. Android shares to the web scanner for review.

For a deeper investigation, a signed-in user explicitly asks Claude to check the case. The agent can follow redirects, look up domain age or request another isolated visit. It has up to eight tool calls. Only filtered observations go to Claude. Screenshots go back to the person scanning. If the investigation fails, the original verdict remains visible.

## What CatPhish keeps

- **Message bodies are analysed, then discarded.** The database keeps the verdict, sender, subject and defanged indicators, never the message itself.
- **Links in your message are never opened in your browser.** Reports defang them (`hxxps://example[.]com`).
- **No passwords.** Sign-in is Google only, so there is no password to leak.
- **Guest limits use a hashed IP**, cleared after 48 hours.

The [privacy policy](https://catphishai.com/privacy) lists every third party a scan can reach.

## From the terminal

The engine runs without the web app:

```bash
python -m threadline samples/phish-0ffice365.eml
python -m threadline suspicious.eml --report case.md   # Markdown case file
python -m threadline suspicious.eml --json
python -m threadline samples/smish-cra.txt --sms --sender "+1 555 013 4477"
```

`--offline` skips every network lookup; the header and link checks still run.

## Code map

```
threadline/     the investigation engine
  parser.py     raw email -> headers, auth results, sender IP, bodies, attachments
  auth.py       SPF / DKIM / DMARC and spoofing findings
  urlscan.py    link extraction and look-alike detection
  reputation.py RDAP, VirusTotal, AbuseIPDB, URLhaus
  sms.py        text-message (smishing) analysis
  sandbox.py    the locked-down link browser
  ai.py         the AI review
  scanner.py    orchestration, scoring and the attack chain
  db.py         SQLite: users, sessions, case history
app.py          FastAPI backend: pages and JSON API
static/         the web UI
extension/      the Chrome and Firefox extension
tools/          benchmark and usage reports
```

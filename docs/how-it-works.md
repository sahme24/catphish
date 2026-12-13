# How CatPhish works

A scan has three stages: gather the evidence, weigh it, and tell you what to do.

## 1. Gather the evidence

The investigation engine lives in the `threadline/` package. Every scan runs these checks:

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

For signed-in scans, two more steps run:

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
| Link sandbox screenshots | First website scan | Yes |
| AI review | First website scan when available | Yes |
| Case history | No | Yes |

Scan limits reset at midnight UTC. A guest AI review counts toward the daily three if you sign in from that browser the same day. The extension runs basic checks for guests. Guest AI has a separate site-wide limit of 200 calls per UTC day by default. There are also short-term limits on scan frequency and available capacity for everyone, including people using their own AI keys. A guest's first website scan each day is a full scan and can visit linked sites; later guest checks and extension guest checks do not. Every visit skips recognizable private links. Results show which checks returned evidence.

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

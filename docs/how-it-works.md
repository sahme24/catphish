# How CatPhish works

[Explore the interactive architecture](https://catphishai.com/architecture) or [open its source](../static/architecture.html).

The Chrome and Brave extension checks visible text locally for requests involving payments or credentials, mismatched link labels and visible form structure. Those notes give context alongside the server score. Opening an email alone does not trigger a scan. In Gmail a scan sends every header except Bcc and the plain text and HTML of the email, with attachment contents, embedded files and pictures removed in the browser (`content/original.js`), so the sign-in checks and the spam filter can read it. In Outlook it sends the sender, subject, start of the text and links, which can't show the original sign-in headers; paste the full email source for those checks.

## 1. Gather the evidence

The investigation engine lives in the `threadline/` package. Available checks depend on the input, consent and service configuration.

| Category | What's checked |
| --- | --- |
| Authentication | SPF, DKIM and DMARC results, and the real sender IP recovered from the `Received` chain |
| Spoofing | Reply-To and Return-Path mismatches, sender names claiming a brand the email didn't come from (Canadian banks, Interac, the CRA, Canada Post and 407 ETR included), company names on free mail accounts. The name check stays quiet when SPF, DKIM or DMARC passes for one of the brand's own domains |
| Links | Look-alike domains (`0ffice365`, `paypa1`, `rnicrosoft`), punycode, `@` tricks, high-abuse TLDs, shorteners, link text that doesn't match the real address, links to bare IP addresses |
| Attachments | Executable and macro-capable file types, and a SHA-256 hash for every file |
| Wording | Urgency, requests for credentials and claims of authority in 10 languages: English, French, Spanish, Portuguese, Italian, German, Arabic, Russian, Hindi and Chinese. A message in another language is marked as not covered instead of being judged as English |
| Email stories | Receipts for something you never bought, with a number to call or from the wrong address, and bills with new bank details and pressure to pay. Each needs several signs at once, because real companies send receipts and change banks too |
| Filter-dodging tricks | 37 checks rewritten from [Sublime Security's open detection rules](https://github.com/sublime-security/sublime-rules): links scrambled, split or broken up with hidden letters, hidden script that builds the email or redirects you, text hidden with layout tricks or invisible characters, fake "safe sender" banners, made-up mail program names, police and romance openers, remote-control install steps, and calendar files posing as documents. Only hidden code or a broken-up link can flag a message alone; the rest add to other signs. Each one that fires shows in the check list with the rule it came from. See [Scam lists and credits](#scam-lists-and-credits) |
| Commands to paste | A fake human check, update or error that tells you to open Run, Terminal, PowerShell or the File Explorer address bar, paste something and press Enter (known as ClickFix). It takes several signs at once, so IT help, installers of well-known projects and articles about the trick are left alone. Read in messages, screenshots, pictures in an email and pages the link sandbox opens |
| Saved scam lists | Copies of three public scam lists, kept on our server and refreshed through the day, so these lookups send the link to nobody. See [Scam lists and credits](#scam-lists-and-credits) |
| Reputation | Domain age through RDAP (no key needed), VirusTotal, AbuseIPDB and URLhaus |
| History | Senders and domains that already showed up in earlier cases |
| Texts (smishing) | Brand lures pointing at unofficial domains, gateway or full-number senders (typed in, or shown at the top of a screenshot, whose header is otherwise left out of the word checks), a Canadian or US office that texts from a number abroad, pressure language, common scam stories (a parcel, fine, refund, prize, found phone, paid buyer or account problem) with a link that is not on an official site, a payment or police story with a number to call, words disguised with look-alike letters ("parceI" with a capital i), links written without http, and every link check above |
| Images (OCR) | Links and pressure language hidden in attached or inline images, or in an uploaded screenshot, read with Tesseract and run through the same checks |
| Base models | A close copy of a known scam message (fuzzy signatures), the SpamAssassin mail filter on whole emails (7 points or more adds 20 points on its own), and a Bayes word model when the server has one. They sit between the rules and the decision; see [base models](base-models.md) for weights and measurements |

That is a basic scan. An AI scan can include two more steps. Every guest scan on the website and in extension 1.7.1 or later is an AI scan, and so are an account's daily AI scans.

- **Link sandbox.** A locked-down headless browser on the server follows the link, records the redirect chain and takes a screenshot of where it lands. A scan opens up to five links, as many as fit in 20 seconds: first the ones with warning signs, then one for each website it doesn't know. It leaves out profile pages on social networks, because those sites show a scanner a sign-in page. An error page or an empty page never counts as a page we saw. It refuses private and internal addresses, so a link can't be used to probe the server's network. It also looks for steps that tell you to paste and run a command, in what the page shows and in its code, and notes whether the page fills the clipboard. It never clicks anything, so steps that a page only fetches after a click stay unseen. The copied text is never kept, run or sent anywhere.
  Links that look personal, such as sign-in, confirm and unsubscribe links, are skipped. On the website you can choose "Open it anyway" for one of them. That can only keep or raise the result, never lower it, and the AI doesn't read the new page.
- **AI review.** The AI sees filtered text and findings with links reduced to domains, and forms its own verdict on the evidence. It can always raise the risk. It can lower it by at most one step (never straight from the highest to the lowest), and not at all when there's hard proof: a malware or URLhaus hit, a website on CERT Polska's official warning list, a page caught hiding from scanners, or text in the message written to instruct an AI checker. That last one is caught by plain code before the AI reads anything, so a scam can't talk its way to a reassuring result.

## 2. Weigh it

Each finding adds to a 0–100 risk score. What you see first is one of three plain results, and the number sits in the details:

- **Likely scam.** The score is high. Don't click or reply.
- **Be careful.** The score is in the middle, or our own checks flagged the message and the AI lowered it.
- **Nothing found.** The score is low and no check flagged the message. When the AI review didn't run or a check couldn't finish, it says **Nothing found by our checks**, and the advice says what didn't run. An email we couldn't read, because it's locked, only a picture or only a file, says **We couldn't read this email** and what you can do instead.

The mapping is in `threadline/outcome.py`. CatPhish never calls a message "clean", and every result comes with a safe way to check it. On a scan with an AI review, the AI's verdict on the evidence becomes the case's single verdict, with a plain-English explanation. The heuristic score is one more piece of evidence it weighs. There is never a second badge that disagrees with the first.

**Nothing found** is not a guarantee, and the result always says so. A plain **Nothing found** is only shown when the AI review ran and answered. If the daily AI scans are used up, outside checks are turned off, the AI is down, or a self-hosted server has no AI, a low score says **Nothing found by our checks** instead, because the built-in checks alone miss some scams. When the AI review fails, the server tries it once more before giving up.

Under every result is a list of which checks ran, which were skipped or failed and why, and who received what. It's built from what happened in that scan.

## 3. Tell you what to do

Every result carries an action plan for the kind of scam the message looks like (bank, parcel, tax, invoice, password, job offer, family emergency, crypto, a command to paste, or a general plan): what it wants you to do, what to do in the next five minutes, what not to do, what to do if you already clicked, and who to contact. The plans are fixed, reviewed text in `threadline/playbooks.py`; the AI can only pick which one applies, never write the steps. The plan for a pasted command is picked by its own check, not by the AI. Below that are steps for this message, such as how to report it. Cases can be exported as Markdown or JSON.

## Limits

| | Guest | Signed in (Google or an emailed code) |
| --- | --- | --- |
| Scans | A daily allowance per network, then a request to sign in | More AI scans each day, then basic scans with no daily limit |
| AI review | On every guest scan | On the daily AI scans |
| Link sandbox screenshots | On every guest scan | On the daily AI scans |
| Investigate deeper | No | Yes, with a daily limit |
| Case history | No | Yes |

Scan limits reset at midnight UTC. Once the day's guest scans are used, sign in to keep scanning or come back tomorrow. Once an account's AI scans are used, basic scans keep going with no daily limit. A basic scan runs the built-in checks and lookups, with no AI review and no links opened. Scans on your own AI key don't count toward the limit. If you had a guest AI review and sign in from that browser the same day, it counts as one of that day's AI scans.

Guests share one daily AI budget, and accounts share another. If one is used up, those scans still run without the AI review and say so.

The extension asks for your agreement before it sends anything (since version 1.6). Guests on versions 1.6 and 1.7.0 get AI only when theirs is the network's first guest scan of the day, because that is what those versions ask them to agree to. Guests on older releases get basic checks. Quick Check on iPhone extracts text on the device and requests a limited server scan with no AI, outside lookups or link visits, so it never says Nothing found. Android shares to the web scanner, which works like any other website scan.

For a deeper investigation, a signed-in user explicitly asks Claude to check the case. The agent can follow redirects, look up domain age or request another isolated visit. It has up to eight tool calls. Only filtered observations go to Claude. Screenshots go back to the person scanning. If the investigation fails, the original verdict remains visible.

## Was this right?

Under a result you can answer Yes, No or Not sure. CatPhish records the answer, the case number and which result it was about, never message content.

## What CatPhish keeps

- **Message bodies are analysed, then discarded.** The database keeps the verdict, sender, subject and defanged indicators, never the message itself.
- **Links in your message are never opened in your browser.** Reports defang them (`hxxps://example[.]com`).
- **No passwords.** Sign-in is through Google or an emailed code, so there is no password to leak.
- **Guest limits use a hashed IP**, cleared after 48 hours.

The [privacy policy](https://catphishai.com/privacy) lists every third party a scan can reach.

## Scam lists and credits

The server downloads these lists in the background and checks links against its own copies. It never opens an address from a list, and it stores fingerprints of the entries instead of the addresses.

| List | What counts as a match | What it does to the result | Refreshed |
| --- | --- | --- | --- |
| [CERT Polska warning list](https://cert.pl/en/warning-list/) | The website or a subdomain of it. Entries older than 6 months are dropped | Likely scam, and the AI can't lower it | Every 3 hours |
| [PhishDestroy destroylist](https://github.com/phishdestroy/destroylist), the project's own list of live sites | The website itself | A warning sign. On its own it leads to Be careful | Every 3 hours |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), every link the project has collected | The exact link only, never a whole website | A strong warning sign the AI still weighs | Once a day |

Lists make mistakes, so a few rules limit the damage. Places anyone can publish on (Google Docs, github.io, web.app, link shorteners) and well-known brands never match as a whole website, even if a list names them. A broken or suspiciously small download never replaces a good copy. A copy that couldn't be refreshed for 3 days isn't used, and a result only names the lists that were really checked. Phishing.Database doesn't date its entries, so an old link stays until the project removes it.

Credits:

- **CERT Polska** allows use of its list ["by any user for any purpose"](https://cert.pl/en/warning-list/). CatPhish isn't connected to or endorsed by NASK-PIB or CERT Polska.
- **PhishDestroy destroylist** is under the [MIT License](https://github.com/phishdestroy/destroylist/blob/main/LICENSE), copyright (c) 2019 PhishDestroy.
- **Sublime Security detection rules**: the checks in `threadline/sublime_rules.py` are our own rewrite of rules from [sublime-security/sublime-rules](https://github.com/sublime-security/sublime-rules) at commit `fed3decb2f86d964e77f9843a1171d56005771e6`, under the MIT License, copyright (c) 2025 Sublime Security. The full notice is in [NOTICE](../NOTICE). CatPhish isn't connected to or endorsed by Sublime Security.
- **Phishing.Database** is under the [MIT License](https://github.com/Phishing-Database/Phishing.Database/blob/master/LICENSE), copyright (c) 2018-2025 Mitchell Krog, Nissar Chababy and Phishing.Database Contributors.

## From the terminal

The engine runs without the web app:

```bash
python -m threadline samples/phish-0ffice365.eml
python -m threadline suspicious.eml --report case.md   # Markdown case file
python -m threadline suspicious.eml --json
python -m threadline samples/smish-cra.txt --sms --sender "+1 555 013 4477"
```

`--offline` skips every network lookup; the header and link checks still run, and so do the saved scam lists if a server has downloaded them next to the same database.

## Code map

```
threadline/     the investigation engine
  parser.py     raw email -> headers, auth results, sender IP, bodies, attachments
  auth.py       SPF / DKIM / DMARC and spoofing findings
  urlscan.py    link extraction and look-alike detection
  feeds.py      saved copies of public scam lists
  reputation.py saved lists, RDAP, VirusTotal, AbuseIPDB, URLhaus
  sms.py        text-message (smishing) analysis
  clickfix.py   steps that tell you to paste and run a command
  sublime_rules.py  checks rewritten from Sublime Security's open rules
  sandbox.py    the locked-down link browser
  ai.py         the AI review
  base_models.py fuzzy signatures, SpamAssassin and the Bayes model
  scanner.py    orchestration, scoring and the attack chain
  outcome.py    the three plain results, the check list and what left the device
  db.py         SQLite: users, sessions, case history
app.py          FastAPI backend: pages and JSON API
static/         the web UI
extension/      the Chrome and Firefox extension
tools/          benchmark and usage reports
```

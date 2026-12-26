# Base models

CatPhish works in layers. Each layer can see what the earlier ones found.

1. **Parse.** The email or text is read into its parts: headers, sender, sign-in checks, text, links, attachments (`parser.py`, `sms.py`).
2. **Normalize.** Disguised letters, hidden text and HTML are turned into what a person reads (`disguise.py`, `htmltext.py`, and `normalize.py` for the Bayes model).
3. **Signals.** The rules: sign-in checks, look-alike links, wording, scam stories, saved scam lists, outside lookups.
4. **Base models.** Three extra opinions, each weighted by how far we can trust it (`base_models.py`).
5. **Decision.** The score, the three results in `outcome.py`, and the AI review on top (`ai.py`), which sees every finding above with its weight.

Every base model is listed under the result in "What we checked", with what it did in plain words. None of them sends anything off the server, and none learns from what people scan.

## The three base models

| Model | Runs on | What it can do | Why |
| --- | --- | --- | --- |
| Fuzzy signatures (`signatures.py`) | Texts and emails with enough words to compare | A close copy of a known scam raises the score on its own | Matched none of about 4,300 ordinary emails and about 1,150 ordinary texts we tried |
| SpamAssassin (`spamassassin.py`) | Whole emails only, headers included | A high SpamAssassin score is enough for a warning on its own. A lower one is shown but adds nothing | It has the data it needs on a whole email |
| Bayes word model (`bayes.py`) | When a server has the model file | Makes a warning a little stronger when the rules already gave one | Never flags a message itself |

### Fuzzy signatures

A message counts as a close copy when it shares most of its three-word runs with one known scam, and is clearly closer to that scam than to any known ordinary message. Links, addresses and numbers are left out first, so a campaign with a new link is still found.

`threadline/patterns/known_scams.json` holds CRC32 hashes of three-word runs, never text: 7,210 scam templates and 5,369 ordinary messages, about 2 MB in memory. Collections of reported scams also hold genuine messages that somebody reported by mistake, so a reported message is used only when it was sorted as a scam by hand (or is a near copy of one), when its collection files it as a scam that starts as a wrong number or a family member, or when its words alone, without the link, already make the other checks warn. Genuine texts and adverts from those collections are on the ordinary side. Anything within 0.30 of a test message (the dev and hidden sets, `tests/holdout`, `tests/gate`, the invented ordinary texts) was left out, so the fingerprints can't make a test look better. That also means the test sets can't show the gain.

Measured on 23 December 2026 (the first two rows on 19 December, with the longer list):

| Set | Close copies |
| --- | --- |
| Distinct licensed scam texts held back from the fingerprints (1 in 5) | 1,405 of 4,696 (29.9%): campaigns repeat |
| SpamAssassin public ham (2002), 4,150 emails | 0 |
| Dev set ordinary, 67 messages | 0 |
| Invented ordinary texts (gate 41, own model 63) and synthetic mail (41) | 0 |
| Written ordinary texts, 1,100 | 0 |
| Recent genuine texts that people asked about, 111 | 0 (2 with the longer list) |

The clean-up of 23 December was checked on the hand-sorted messages themselves. They are part of the list, so this shows that the mistake is gone, not how the list does on new messages:

| Hand-sorted reported messages | With the longer list | Now |
| --- | --- | --- |
| Genuine texts reported by mistake, 1,200 | 1,119 | 0 |
| Adverts, 356 | 270 | 0 |
| Scams, 1,568 | 1,486 | 1,482 |

### SpamAssassin

SpamAssassin 4.0 from Debian runs as `spamd` in the app container (`deploy/start.sh`), reached through `spamc` on a private path in `/tmp`. Rules are updated by `sa-update` (signed) when the image is built. `deploy/spamassassin.cf` and `spamd --local` turn off every network test (DNS block lists, Razor, Pyzor, DCC) and every kind of learning (Bayes, auto-learn, per-sender memory). Its log goes nowhere, because it would name each message. The copy it reads has attachment contents emptied and is never stored.

It only runs on a whole email: one with `Received`, `Message-ID` and `Date` headers (forwarded mail, an .eml file, a pasted "Show original", or a Gmail scan from the extension, which now sends the original without Bcc, attachment contents or embedded files). On part of an email it doesn't run, and the check says why.

Measured inside the image with the network off, 19 December 2026:

| Set | 5 points or more | 10 or more |
| --- | --- | --- |
| Dev real scam emails (63) | 7 | 3 |
| SpamAssassin public ham (2002), every 4th (1,037) | 19 (1.8%) | 0 |
| Dev and synthetic modern ordinary emails (36) | 0 | 0 |
| The extension's short form, word and link rules only, any set | never reached 1 point | |

Full scans (the same 1,038 ham and 99 dev and synthetic emails):

| Counted from | Dev scam emails flagged (63) | 2002 ham flagged (1,038) | Modern ordinary flagged (36) |
| --- | --- | --- | --- |
| Not counted | 27 | 81 | 0 |
| SpamAssassin's own line | 30 | 103 | 0 |
| The higher line we use | 30 | 83 | 0 |

Between the two lines it flagged old ordinary mail (mostly rules about mail servers without reverse DNS) and caught no extra scam, so it counts from the higher one. Without network tests SpamAssassin is much weaker than on a mail server.

Cost: the image grows from 456 MB to 554 MB. `spamd` (one parent and one child) adds about 105 MiB of memory: the app container went from 101 MiB to 207 MiB idle. A whole email takes about 0.1 to 0.3 seconds. At most two are checked at once; more wait.

### Bayes word model

A naive Bayes model over normalized words, hashed with a keyed BLAKE2b, in the lab's `local_model` format (version 1). Only its `bayes` table is used; the file's `logistic` table is ignored.

The first model was trained on 19 December 2026 on private mail and public scam collections. It is not in this repository and never will be: it can't be shared. Its own report: 1.7% false alarms on ordinary mail from senders it never saw, but it caught only about half of recent real scam emails. So it only counts when the rules on their own already gave a warning. It can make a warning stronger, never create one.

Measured with that model, offline rules, 19 December 2026:

| Rule | Dev scam emails flagged (63) | Dev scam emails "Likely scam" | Old ham flagged (4,150) | Modern invented ordinary flagged (53) |
| --- | --- | --- | --- | --- |
| No model | 27 | 9 | 315 | 1 |
| Counted next to any warning sign | 39 | | 637 | 4 |
| Counted only next to a warning (what we use) | 27 | 15 | 315 | 1 |

Dev scam texts reaching "Likely scam" went from 4 to 12 of 52.

#### Adding a model to your server

The image doesn't contain a model. Copy your own model file onto the data volume, readable only by the app's user (UID 10001), set `REPORTIT_BAYES_MODEL` in the repo-root `.env` to its path in the container, such as `/data/bayes-model.json`, and recreate the app.

To roll back, remove the line from `.env` and recreate the app. Replacing the file takes effect on the next scan. The check reads "Not set up on this server" until the file is there.

## Data credits

The fingerprints in `known_scams.json` are derived from these collections. Only hashes of three-word runs are kept; adverts were dropped first.

- **Fishing for Smishing** (IMC 2025), Agarwal, Papasavva, Suarez-Tangil and Vasek, https://github.com/reportsmishing/Smishing-Dataset-IMC25. Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- **SMS Phishing Dataset**, Mishra and Soni, 2022, https://data.mendeley.com/datasets/f45bkkt8pr/1 (DOI 10.17632/f45bkkt8pr.1). Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Its smishing texts are scam fingerprints; its ordinary and advert texts are the ordinary side.
- **wspr-ncsu sms-phishing**, Nahapetyan and others, IEEE S&P 2024, https://github.com/wspr-ncsu/sms-phishing. MIT licence:

  > Copyright (c) 2023 wspr-ncsu. Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions: The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

Not used: phishing_pot (non-commercial licence), the SpamAssassin corpus (no licence; used only to measure), PhishPLENS.

The fingerprint file is rebuilt by a private script next to the data (it reads licensed downloads that are not in this repository) with `signatures.build()`. Bump its `version` whenever it changes.

# Real-world benchmark

The [scorecard](./scorecard.md) is measured on 51 messages we wrote ourselves. That is useful for catching regressions, but it is not proof that CatPhish works on real mail. This page measures it on thousands of real, public messages instead, and checks what each part of the scan adds.

Measured on 20 December 2026, on main at `edf622c`.

## In short

- **Phishing email:** CatPhish flagged **49.4%** of 1,436 real phishing emails from 2022 to 2025 (95%: 46.8% to 52.0%), and called 25.8% of them "Likely scam". That is the scan alone, without the outside lookups, the safe link sandbox or the AI review that the live site adds.
- **Today's ordinary email (owner's inbox, not shareable):** on 8,300 ordinary emails from 2022 to 2026 in the project owner's own inbox, it flagged **17.6%** (1,461; 95%: 16.8% to 18.4%) and called 3.3% "Likely scam". This rate is **provisional**: it rests on our own hand check of the flagged emails, and the owner is now checking every flagged email and a random sample of the others himself. That is far too many. Most of them are shop, sports, streaming and community newsletters: six regular senders account for 78% of the false alarms. This is the number that best matches what a person would see today, and it is the main thing to fix.
- **Old ordinary email (public, from 2002):** it flagged **7.8%** of 4,069 ordinary emails (95%: 7.0% to 8.7%), and called only 0.3% "Likely scam". On the 1,512 of them that were never used while tuning, it was **6.9%** (95%: 5.8% to 8.3%). Almost all of these false alarms (298 of 318) were mailing-list or newsletter mail. This set is public, so anyone can check this number, but it is from 2002 and says little about today's mail.
- **Spam texts:** it flagged **25.0%** of the 52 spam texts that were never used in tuning (95%: 15.2% to 38.2%). Across all 628 spam texts it was 40.1%, but most of those texts were also in the material CatPhish's fingerprints were made from, so that figure flatters it. This set is marketing spam, not scams.
- **Ordinary texts:** **no false alarms** on 4,467 ordinary texts (95%: 0.0% to 0.1%), or on the 136 never used in tuning (95%: 0.0% to 2.7%).
- **What earns its place:** for email, the sign-in checks, the scam story checks, the link checks, SpamAssassin, the attachment checks and the hidden text checks each catch scams nothing else catches. For texts, the fuzzy signatures do almost all the work. Several parts caught nothing on their own here; see [What each part adds](#what-each-part-adds).

## What we tested

| Collection | What it is | Messages used | Licence |
| --- | --- | --- | --- |
| [Nazario phishing corpus](https://monkey.org/~jose/phishing/), 2022 to 2025 | Real phishing emails sent to one person's mailbox | 1,436 | CC BY 4.0, Jose Nazario |
| [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/), easy_ham, easy_ham_2 and hard_ham | Real ordinary email from 2002, mostly mailing lists and newsletters | 4,069 | No formal licence; offered by the Apache SpamAssassin project for testing filters |
| Owner's inbox, assumed normal (not shareable) | The project owner's own inbox, 2022 to 2026, with full headers | 8,313 (8,300 after the hand check) | Private: read on one machine, never copied, shared or sent anywhere |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | Real text messages from around 2010 to 2012, marked spam or ordinary | 628 spam, 4,467 ordinary | CC BY 4.0, Almeida and Gomez Hidalgo |

The UCI texts are marked **spam**, not scam. Most of that spam is prize, ringtone and chat-line marketing. CatPhish is built to warn about scams, so its catch rate on this set is not a scam catch rate.

**The owner's inbox** was scanned offline on the owner's own machine, with the folder opened read-only and the network switched off. Only totals are published here. On that machine, the scan writes one line per email to a results file that git ignores: a sequence number, the year, the scores and the titles of the reasons (with any detail after a colon cut off). It holds no sender, address, subject, link, text or file name. The sequence number is the email's place in the folder's file list, so someone with the folder could match a line back to an email; the file stays on that machine. Online lookups refuse to run on anything but the three public collections, so nothing from the inbox is sent to any outside service. It is not guaranteed clean, so every email CatPhish flagged was checked by hand. 13 of the 1,474 flagged turned out to be real scams (prize, fake sign-in, call-this-number, shared-document and loan scams). They are taken out of the ordinary count, and the rates below are after that correction.

None of the public files are in this repository. `python -m tools.benchmark fetch` downloads them from the addresses above into a folder that git ignores, and checks each file against a pinned SHA-256 before using it.

**How we counted.**

- A message is **caught** when CatPhish shows "Be careful" or "Likely scam". An ordinary message shown that way is a **false alarm**.
- Every rate has its count and a 95% Wilson interval, the range the true rate most likely falls in.
- Exact copies (same words, ignoring case and spacing) were counted once per collection.
- Headers added by the collections' own spam filters were removed before scanning, so their verdicts could not leak in.
- The files are only read as data. Nothing in them is run, and **no link in them was opened**, not even in a sandbox.

## Results

These are for the scan that runs on the server with no outside help: the built-in checks, SpamAssassin, the saved scam lists, the fuzzy signatures, the word model and text in pictures. The live site adds outside lookups, the safe link sandbox and the AI review on top; see [Lookups and the AI review](#lookups-and-the-ai-review).

### Email

| | Result |
| --- | --- |
| Phishing caught | 49.4% (709 of 1,436; 95%: 46.8% to 52.0%) |
| Phishing shown as "Likely scam" | 25.8% (370 of 1,436; 95%: 23.6% to 28.1%) |
| False alarms, all ordinary mail | 7.8% (318 of 4,069; 95%: 7.0% to 8.7%) |
| False alarms, ordinary mail never used in tuning | 6.9% (105 of 1,512; 95%: 5.8% to 8.3%) |
| Ordinary mail shown as "Likely scam" | 0.3% (13 of 4,069; 95%: 0.2% to 0.5%) |

By year and by mailbox:

| Set | Result |
| --- | --- |
| Phishing, 2022 | 54.1% caught (119 of 220; 95%: 47.5% to 60.5%) |
| Phishing, 2023 | 52.8% caught (206 of 390; 95%: 47.9% to 57.7%) |
| Phishing, 2024 | 48.3% caught (183 of 379; 95%: 43.3% to 53.3%) |
| Phishing, 2025 | 45.0% caught (201 of 447; 95%: 40.4% to 49.6%) |
| Ordinary, easy_ham | 7.3% false alarms (179 of 2,462; 95%: 6.3% to 8.4%) |
| Ordinary, easy_ham_2 | 6.3% false alarms (86 of 1,372; 95%: 5.1% to 7.7%) |
| Ordinary, hard_ham (picked by the collection to look like spam) | 22.6% false alarms (53 of 235; 95%: 17.7% to 28.3%) |

The catch rate falls a little with each newer year. In a sample we read, the missed phishing was mostly short "your mailbox is full", "shared document" and "payment notice" emails with one link; 281 of the 727 misses showed nothing at all.

### Today's ordinary email: owner's inbox (not shareable)

| | Result |
| --- | --- |
| False alarms, as labelled | 17.7% (1,474 of 8,313; 95%: 16.9% to 18.6%) |
| Flags that a hand check found to be real scams | 13 of 1,474 |
| **False alarms, real scams taken out (provisional)** | **17.6% (1,461 of 8,300; 95%: 16.8% to 18.4%)** |
| Ordinary mail shown as "Likely scam" | 3.3% (278 of 8,300; 95%: 3.0% to 3.8%) |
| 2022 | 19.3% (314 of 1,630; 95%: 17.4% to 21.2%) |
| 2023 | 24.0% (474 of 1,971; 95%: 22.2% to 26.0%) |
| 2024 | 13.7% (213 of 1,557; 95%: 12.1% to 15.5%) |
| 2025 | 14.6% (201 of 1,381; 95%: 12.8% to 16.5%) |
| 2026 | 14.7% (259 of 1,761; 95%: 13.1% to 16.4%) |

One inbox is one person's mix of senders, so another person's rate could be quite different. Here, six regular newsletter senders account for 78% of the false alarms.

### Text messages

| | Result |
| --- | --- |
| Spam caught, all 628 | 40.1% (252 of 628; 95%: 36.4% to 44.0%) |
| Spam caught, with the fuzzy signatures off | 17.2% (108 of 628; 95%: 14.4% to 20.3%) |
| Spam caught, 52 texts never used in tuning | 25.0% (13 of 52; 95%: 15.2% to 38.2%) |
| False alarms, all 4,467 ordinary texts | 0.0% (0 of 4,467; 95%: 0.0% to 0.1%) |
| False alarms, 136 ordinary texts never used in tuning | 0.0% (0 of 136; 95%: 0.0% to 2.7%) |

The fair number for texts is the 25.0%, with its wide range: only 52 spam texts were never used in tuning.

A scan took a median of 0.07 seconds here, not counting the lookups and the AI review.

## What each part adds

We ran the scan again with one part switched off at a time. A part's **only catches** are the scams caught with it and missed without it. The **false alarms it adds** are the ordinary messages flagged with it and not without it.

**Email** (1,436 phishing, 4,069 ordinary):

| Part switched off | Phishing caught without it | False alarms without it | Its only catches | False alarms it adds |
| --- | --- | --- | --- | --- |
| None (the full scan) | 49.4% | 7.8% | | |
| Sign-in checks | 29.8% | 0.8% | 281 | 284 |
| Scam story checks | 40.8% | 6.9% | 123 | 39 |
| Link checks | 43.0% | 4.4% | 92 | 138 |
| SpamAssassin | 43.0% | 7.6% | 91 | 7 |
| Attachment checks | 45.5% | 7.7% | 55 | 3 |
| Hidden or disguised text | 46.5% | 7.8% | 41 | 0 |
| Wording checks | 47.8% | 5.1% | 23 | 111 |
| Sublime rules | 48.7% | 7.8% | 10 | 0 |
| Saved scam lists | 49.2% | 7.8% | 3 | 0 |
| Paste-a-command check | 49.4% | 7.7% | 0 | 6 |
| Text in pictures | 49.4% | 7.8% | 0 | 0 |
| Fuzzy signatures | 49.4% | 7.8% | 0 | 0 |
| Word model (Bayes) | 49.4% | 7.8% | 0 | 0 |

**Owner's inbox** (8,300 ordinary emails from 2022 to 2026, not shareable; only false alarms can be measured):

| Part switched off | False alarms without it | False alarms it adds |
| --- | --- | --- |
| None (the full scan) | 17.6% | |
| Link checks | 4.8% | 1,065 |
| Sign-in checks | 7.4% | 844 |
| Wording checks | 14.0% | 301 |
| Scam story checks | 17.0% | 50 |
| Hidden or disguised text | 17.6% | 1 |
| Every other part | 17.6% | 0 |

**Texts** (628 spam, 4,467 ordinary): the fuzzy signatures make 144 catches nothing else makes (8 of them among the 52 texts never used in tuning), and the text story checks make 9. No other part caught a spam text on its own, and no part added a false alarm.

What this says, part by part:

- **Earn their place on email:** SpamAssassin (91 catches for 7 false alarms), the attachment checks (55 for 3), hidden or disguised text (41 for 0), the scam story checks (123 for 39) and the Sublime rules (10 for 0).
- **Catch a lot, and also cause most false alarms:** the link checks (92 catches, 138 false alarms on the 2002 mail, and 1,065 of the 1,461 in the owner's inbox), the sign-in checks (281 catches; 284 and 844 false alarms) and the wording checks (23 catches; 111 and 301 false alarms). The inbox shows this is a problem with today's newsletters too, not only with old mailing lists. These three are where false alarms have to come down.
- **Caught nothing on their own here:**
  - the fuzzy signatures on email (they were built mostly from texts),
  - the word model (by design it never flags a message on its own; it moved 169 phishing emails and 5 ordinary emails up to "Likely scam"),
  - text in pictures (only 93 emails had a picture to read),
  - the saved scam lists (3; the lists hold today's scam addresses, and these emails are up to four years old),
  - the paste-a-command check (no catches; 6 false alarms, all replies in one technical mailing-list thread; that kind of scam is newer than most of this set).
  These are worth keeping an eye on, not removing on this evidence alone: each targets something these old collections barely contain.
- **On texts,** the sender, lure, wording, link, hidden text and scam list checks caught nothing the others did not. Texts in this set are mostly marketing spam from around 2011, before most of today's text scams.

## Lookups and the AI review

The live site can also ask outside services about a message's links and attachments (VirusTotal, AbuseIPDB, URLhaus, Hybrid Analysis, and the domain registration records, RDAP), and has an AI review read the whole case. On this benchmark:

| Step | Status |
| --- | --- |
| VirusTotal, AbuseIPDB, URLhaus, Hybrid Analysis | **Not run.** They need keys, and the run that uses them is waiting for an OK on its cost and quota use. |
| AI review | **Not run**, for the same reason. |
| Domain registration records (RDAP) | Run on a fixed sample of 200 messages (50 phishing emails, 50 ordinary emails, 50 spam texts, 50 ordinary texts). |

On the RDAP sample, 47 of 170 domain questions got an answer and 123 got none; most domains in mail this old are gone. It changed no score (an earlier run on the same sample, with 44 answers, changed one score, on a spam text already shown as "Likely scam"), and it never moved a message from "Nothing found" to flagged or back. That is not a fair test of the check: it is built to spot websites set up days before a scam, and these messages are months to years old.

While setting this up we found that the registration lookup had been getting no answer at all on the live site, and fixed it (December 2026).

## Overlap with what CatPhish was tuned on

A test only counts if the messages were not used to build or tune what is being tested. We checked every message against the repository's tests and samples and against the private sets used for tuning, by a hash of its words.

| Check | Result |
| --- | --- |
| Messages that match a test, sample or held-out message in this repository | 0 |
| Messages that match a private tuning set message, left out | 76 (41 ordinary emails, 34 ordinary texts, 1 spam text) |
| Owner's inbox emails that match a private tuning set message | 0 |
| Owner's inbox copies, counted once | 201 |
| Owner's inbox emails the word model learnt from, kept | 4,173 of 8,313 (it can't change whether a message is flagged, only "Likely scam") |
| Exact copies within a collection, counted once | 598 (114 phishing, 40 ordinary emails, 326 ordinary texts, 118 spam texts) |
| Ordinary emails used as a false alarm check while tuning, kept and reported apart | 2,557 of 4,069 |
| Texts in the material the fuzzy signatures were built from, kept and reported apart | 4,331 of 4,467 ordinary, 576 of 628 spam |

The Nazario phishing emails were never used in tuning or in building the fingerprints. The SMS collection turned out to be almost entirely inside a larger collection that the fingerprints were built from, which is why the text results above are split.

## Limits

- **The public ordinary email is from 2002, the phishing from 2022 to 2025.** Mail from 2002 has none of today's sender checks, and most of it is mailing lists, so its 7.8% says little about today's mail. The owner's inbox covers today's mail, but it is one person's inbox and can't be shared, so nobody else can check it.
- **The inbox hand check** was done by us, not by an outside reviewer. It grouped every flagged email by sender, checked each group's sign-in results and subjects, and read each email from an unknown sender or one that failed its sign-in checks. All but 13 came from real shops, services and groups sending their own mail. Scams in the inbox that CatPhish did not flag were not looked for, so this gives no catch rate.
- **Some ordinary mail was used in tuning.** 2,557 of the ordinary emails were used to check for false alarms while tuning, and to set the SpamAssassin and word model lines. Their rate is likely a little better than it would be on new mail; the 1,512 never used came out at 6.9%.
- **The texts are spam, not scams, and mostly from 2011.** Most were also in the fingerprint material. Only 52 spam texts are clean, so that rate has a wide range.
- **One mailbox.** All the phishing went to one person's address, so it leans to the scams aimed at that kind of address (mailbox, webmail and document lures).
- **No AI review, no outside lookups (except one), no sandbox.** The live site adds all three. See below for what was and was not run.
- **Old links.** Many links in a 2022 phishing email no longer exist. Lookups that ask about a website (its age, its reputation) get no answer or a different answer today, so they would look less useful on old mail than they are on a fresh one.
- **Fixed seed.** The online sample is drawn with seed 20261220, so a rerun picks the same messages.

## Running it yourself

```sh
python -m tools.benchmark fetch --lists     # downloads, checks SHA-256, saves today's scam lists
# --known: private texts used to tune CatPhish (matches are left out)
# --built-from: texts the fingerprints were built from (marked)
# --tuned-on: pools used as false alarm checks while tuning (marked)
python -m tools.benchmark prepare --known TUNING_SET.jsonl \
  --built-from FINGERPRINT_SOURCE.jsonl --tuned-on TUNING_POOL.jsonl
sh tools/benchmark/offline-in-container.sh --workers 3   # every message, then once per part off
python -m tools.benchmark report            # the tables on this page, with --json for raw numbers
```

The three lists given to `prepare` are private, so this repository can't ship them. Without them, `prepare` still leaves out copies of the repository's own tests and samples. `report` then says "not checked" for any "never used in tuning" figure that needs a missing list, instead of treating the messages as unseen. The figures on this page were made with all three.

`offline-in-container.sh` runs the scan in the app's Docker image with no network at all, a read-only root, and the code and data read-only; only `.benchmark-data/results/` is writable. `python -m tools.benchmark run` does the same scan without Docker. Either way, `run` also blocks every network connection from inside Python while it scans. SpamAssassin needs `spamd`, which is in the app's Docker image, and the word model needs `REPORTIT_BAYES_MODEL`; without them those rows say the part did not run, instead of showing it adding nothing. To measure your own inbox the same way, set `MAILBOX=FOLDER` (and `PRIVATE=FOLDER` for your tuning lists) and pass `--mailbox /mailbox --years 2022-2026 --known /private/...`. It reads the `.eml` files in memory and writes only the per-email lines described above; `report --mailbox-scams FILE` then takes out the flagged ones you found to be real scams (one message number per line). Add `--known FILE` to `prepare` (one text or JSON line per message) to leave out messages from your own tuning sets.

The older `python -m tools.benchmark CORPUS` still measures a folder of your own `phish/` and `legit/` messages.

**Outside lookups and the AI review** run only on a fixed sample of at most 200 messages, and only when asked:

```sh
python -m tools.benchmark online --limit 200 --max-usd 2 [--no-ai] [--dry-run]
```

It never opens or follows a link. Each lookup service has a call cap and a pause between calls, set low enough to leave most of a free daily quota for real scans, and any connection to anything other than those services is refused. It stops the AI review before it could go past `--max-usd`, and records what it spent. On a server, `sh tools/benchmark/online-in-container.sh MAX_USD` runs it in a throwaway container that reads the server's existing settings file, so keys are never typed or printed. That container has a read-only root and read-only data, and can write only `.benchmark-data/results/`. Each lookup is counted as answered, no record, failed or skipped by the cap, from the call itself.

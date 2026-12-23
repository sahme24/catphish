# Real-world benchmark

How often does CatPhish catch real scams, and how often does it warn about ordinary mail? This page answers with thousands of real messages, counts and ranges, weak spots included. The [scorecard](./scorecard.md) is separate: it uses 51 messages we wrote ourselves, to notice when a change breaks something.

Measured on 22 December 2026, on main at `7a848f5`. The first version of this page was measured on 20 December at `edf622c`; its numbers are shown as "20 Dec" where that helps.

## In short

A message counts as **caught** or **flagged** when CatPhish says "Be careful" or "Likely scam".

| | Checks alone | With the AI review |
| --- | --- | --- |
| **Phishing emails caught** (public, 2022 to 2025) | **69.5%** (501 of 721; 95%: 66.0% to 72.7%), none of them read by us | **97.2%** (480 of 494; 95%: 95.3% to 98.3%), none of them read by us |
| **Ordinary emails wrongly flagged** (public, from 2002) | **1.1%** (16 of 1,512; 95%: 0.7% to 1.7%), none used in tuning | **0.5%** (2 of 371; 95%: 0.1% to 1.9%), none used in tuning |
| **Ordinary emails wrongly flagged** (one person's inbox, 2022 to 2026) | **1.1%** (94 of 8,299; 95%: 0.9% to 1.4%), but we tuned on this inbox | Not measured: private mail is not sent to an AI company for a test |
| **Scam texts caught** (public reports) | **53.0%** (3,368 of 6,354; 95%: 51.8% to 54.2%), none of them read by us | Not measured |

The live site runs the checks and then the AI review. When the AI review isn't available, for example after the daily limit, you get the checks alone.

**Read these numbers with care:**

- **The AI may have seen these emails before.** Both email collections are public, so they may have been in the material the AI model learned from. Its score on brand new scams could be lower than 97.2%.
- **The public ordinary email is from 2002.** It says little about today's mail.
- **One inbox is one person's inbox,** and we used it to find and fix false alarms. In another inbox, expect more than 1.1%.
- **Our weakest spot is ordinary texts from companies, schools and other senders.** None of the 4,467 public ordinary texts was flagged, but those are mostly friends chatting around 2011. On 461 newer-style ordinary texts written for this test, 9 were flagged: 2.0% (95%: 1.0% to 3.7%).
- **Without the AI review, the checks miss about 3 in 10 phishing emails and almost half of the reported scam texts.** *Nothing found* never means a message is safe.

## What we tested

| Collection | What it is | Messages used | Licence |
| --- | --- | --- | --- |
| [Nazario phishing corpus](https://monkey.org/~jose/phishing/), 2022 to 2025 | Real phishing emails sent to one person's mailbox | 1,436 | CC BY 4.0, Jose Nazario |
| [phishing_pot](https://github.com/rf-peixoto/phishing_pot), English, 2023 to 2026 | Real junk and scam emails sent to trap mailboxes. Some are plain adverts, and a few are genuine notices | 1,191 | CC BY-NC 4.0, Rodrigo Peixoto |
| [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/), easy_ham, easy_ham_2 and hard_ham | Real ordinary email from 2002, mostly mailing lists and newsletters | 4,069 | No formal licence; offered by the Apache SpamAssassin project for testing filters |
| Owner's inbox (not shareable) | The project owner's own inbox, 2022 to 2026, with full headers | 8,313 (8,299 after taking out the real scams) | Private: read on one machine, never copied, shared or sent anywhere |
| [IMC 2025 smishing dataset](https://github.com/reportsmishing/Smishing-Dataset-IMC25), English | Scam texts that people reported. Some are adverts or genuine notices | 6,354 | CC BY 4.0 |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | Real texts from around 2010 to 2012, marked spam or ordinary | 628 spam, 4,467 ordinary | CC BY 4.0, Almeida and Gomez Hidalgo |
| Ordinary texts written for this test | Invented texts from banks, couriers, schools, charities, employers and friends, written by an AI model that was not shown our rules | 461 | Ours |

**How we counted**

- Every rate has its count and a 95% Wilson interval, the range the true rate most likely falls in.
- Exact copies (same words, ignoring case and spacing) were counted once per collection.
- Headers added by the collections' own spam filters were removed before scanning, so their verdicts could not leak in.
- The files are only read as data. Nothing in them is run, and **no link in them was opened**, not even in a sandbox.

**What "not read" means.** We improved CatPhish between 20 and 22 December, partly by reading messages it got wrong. A score on messages we read is flattering, so each table also shows the ones we did not. For those we looked only at the totals. We did check the totals more than once along the way, so they are a fair guide and not a perfect one. See [What was used while tuning](#what-was-used-while-tuning).

**The owner's inbox** was scanned on the owner's own machine, with the folder read-only and the network switched off. Only totals are published. Nothing from it was sent to any outside service, including the AI. It was not guaranteed clean, so the flagged emails were checked by hand, and the real scams found that way are taken out of the ordinary count.

## Results: checks alone

This is the scan that runs on the server with no outside help: the built-in checks, SpamAssassin, the saved scam lists, the fuzzy signatures, the word model and text in pictures.

### Email

| | 20 Dec | Now |
| --- | --- | --- |
| **Phishing caught, emails we had not read** | 48.7% | **69.5% (501 of 721; 95%: 66.0% to 72.7%)** |
| Phishing caught, all | 49.4% | 71.1% (1,021 of 1,436; 95%: 68.7% to 73.4%) |
| Phishing shown as "Likely scam", emails we had not read | 25.1% | 44.9% (324 of 721; 95%: 41.3% to 48.6%) |
| **False alarms on 2002 mail, never used in tuning** | 6.9% | **1.1% (16 of 1,512; 95%: 0.7% to 1.7%)** |
| False alarms on 2002 mail, all | 7.8% | 1.3% (54 of 4,069; 95%: 1.0% to 1.7%) |
| 2002 mail shown as "Likely scam", all | 0.3% | 0.1% (4 of 4,069; 95%: 0.0% to 0.3%) |

By year and by mailbox, all messages:

| Set | 20 Dec | Now |
| --- | --- | --- |
| Phishing, 2022 | 54.1% | 70.0% caught (154 of 220; 95%: 63.6% to 75.7%) |
| Phishing, 2023 | 52.8% | 81.5% caught (318 of 390; 95%: 77.4% to 85.1%) |
| Phishing, 2024 | 48.3% | 69.9% caught (265 of 379; 95%: 65.1% to 74.3%) |
| Phishing, 2025 | 45.0% | 63.5% caught (284 of 447; 95%: 59.0% to 67.9%) |
| Ordinary, easy_ham | 7.3% | 1.1% false alarms (27 of 2,462; 95%: 0.8% to 1.6%) |
| Ordinary, easy_ham_2 | 6.3% | 0.8% false alarms (11 of 1,372; 95%: 0.4% to 1.4%) |
| Ordinary, hard_ham (picked by the collection to look like spam) | 22.6% | 6.8% false alarms (16 of 235; 95%: 4.2% to 10.8%) |

The newest phishing is still the hardest: 2025 has the lowest catch rate.

**A second collection.** On 1,191 junk and scam emails from phishing_pot that we had not read, the checks flagged **81.6% (972 of 1,191; 95%: 79.3% to 83.7%)**. On the ones from 2026 it was 87.0% (328 of 377; 95%: 83.2% to 90.0%). We had held back 1,343, but had already opened 152 of them on 21 December, so those are left out. They were harder than average, because many of them had got past an email provider's own filter: with them the rate is 80.0% (1,074 of 1,343; 95%: 77.7% to 82.0%). This set was scanned without the saved scam lists. It also holds adverts and a few genuine notices, so 100% is not the goal, and it is not a pure scam catch rate.

### Today's ordinary email: the owner's inbox

| | 20 Dec | Now |
| --- | --- | --- |
| **False alarms, all, real scams taken out** | 17.6% | **1.1% (94 of 8,299; 95%: 0.9% to 1.4%)** |
| False alarms, the third we kept out of the 22 December work | 17.4% | 0.9% (25 of 2,759; 95%: 0.6% to 1.3%) |
| Ordinary mail shown as "Likely scam", all | 3.3% | 0.1% (10 of 8,299; 95%: 0.1% to 0.2%) |
| 2022 | 19.3% | 2.0% (32 of 1,629; 95%: 1.4% to 2.8%) |
| 2023 | 24.0% | 1.5% (29 of 1,971; 95%: 1.0% to 2.1%) |
| 2024 | 13.7% | 1.0% (16 of 1,557; 95%: 0.6% to 1.7%) |
| 2025 | 14.6% | 1.2% (16 of 1,381; 95%: 0.7% to 1.9%) |
| 2026 | 14.7% | 0.1% (1 of 1,761; 95%: 0.0% to 0.3%) |

- **Expect a higher rate in another inbox.** We used this inbox to find and fix false alarms, so the drop from 17.6% is partly CatPhish getting used to these senders. No part of the inbox is fully unseen: on 20 December we went through the reasons for every false alarm in it, the third in the second row included. That third was then kept out of the work on 22 December, except for its totals.
- One newsletter sender accounts for 62 of the 94 false alarms that are left.
- **Real scams:** the hand check on 20 December found 13. This time two emails were flagged that were not flagged before. One is a real scam (a fake mortgage offer) and one is a genuine charity appeal, which counts as a false alarm. All 14 scams are flagged. That is not a catch rate, because we only looked for scams among the flagged emails.
- The hand check is ours. The owner's own check is not finished yet.

### Text messages

| | Result |
| --- | --- |
| **Reported scam texts caught, not read by us** (IMC 2025, fuzzy signatures off) | **53.0% (3,368 of 6,354; 95%: 51.8% to 54.2%)** |
| UCI spam caught, 52 texts never used in tuning | 34.6% (18 of 52; 95%: 23.2% to 48.2%); 20 Dec: 25.0% |
| UCI spam caught, all 628 | 49.2% (309 of 628; 95%: 45.3% to 53.1%); 20 Dec: 40.1% |
| False alarms, 136 UCI ordinary texts never used in tuning | 0.0% (0 of 136; 95%: 0.0% to 2.7%) |
| False alarms, all 4,467 UCI ordinary texts | 0.0% (0 of 4,467; 95%: 0.0% to 0.1%) |
| **False alarms, 461 ordinary texts written for this test** | **2.0% (9 of 461; 95%: 1.0% to 3.7%)** |

- The reported scam texts come with their links and phone numbers blanked out, so we put the same made-up link and number in each. The fuzzy signatures were switched off because they were built from this collection, and the saved scam lists were off too. On the live site both are on.
- The UCI spam is mostly prize, ringtone and chat-line marketing from around 2011, not scams. Most of it was also in the material the fuzzy signatures were made from, so the figure for all 628 is flattering.
- The 9 false alarms on the written texts came from ordinary senders such as a bank, a courier, a school, a recruiter and a charity. This is the weakest spot we know of. These texts are invented, so real ones could do better or worse.

## Results: with the AI review

We took 1,000 phishing emails (Nazario) and 1,000 ordinary ones (SpamAssassin) at random, scanned them, and gave each result to the same AI review and model that the live site uses. No outside lookups and no link sandbox were used.

| | Checks alone | With the AI review |
| --- | --- | --- |
| **Phishing caught, emails we had not read** | 69.8% (345 of 494; 95%: 65.7% to 73.7%) | **97.2% (480 of 494; 95%: 95.3% to 98.3%)** |
| Phishing caught, all | 72.1% (721 of 1,000; 95%: 69.2% to 74.8%) | 97.9% (979 of 1,000; 95%: 96.8% to 98.6%) |
| Phishing shown as "Likely scam", all | 48.1% (481 of 1,000; 95%: 45.0% to 51.2%) | 95.0% (950 of 1,000; 95%: 93.5% to 96.2%) |
| **False alarms on 2002 mail, never used in tuning** | 1.3% (5 of 371; 95%: 0.6% to 3.1%) | **0.5% (2 of 371; 95%: 0.1% to 1.9%)** |
| False alarms on 2002 mail, all | 1.5% (15 of 1,000; 95%: 0.9% to 2.5%) | 0.8% (8 of 1,000; 95%: 0.4% to 1.6%) |
| 2002 mail shown as "Likely scam", all | 0.0% (0 of 1,000; 95%: 0.0% to 0.4%) | 0.1% (1 of 1,000; 95%: 0.0% to 0.6%) |

- The AI review caught 258 phishing emails the checks had missed, and never took a warning away from one. On ordinary mail it took away 12 false alarms and added 5.
- All 2,000 reviews finished. The whole test cost about US$1.40.
- The phishing collection is one person's mailbox, and that person's name and address would give the answer away. We replaced them before the AI saw the emails (777 of the 2,000).
- **What this can't show:** the AI may have learned from these public collections, and the phishing and the ordinary mail are about twenty years apart, which makes them easier to tell apart than two emails from the same week. Treat 97.2% as the score on this test, not a promise about the next scam you get.

## What each part adds

**Measured on 20 December 2026, on the older version `edf622c`, and not repeated since.** A run with every part switched off in turn takes hours. The checks have changed a lot since then, so the totals here are lower than the ones above. Use this section to see which parts matter, not how good CatPhish is today.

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

## Outside lookups

The live site can also ask outside services about a message's links and attachments. They are not part of any number above.

| Step | Status |
| --- | --- |
| VirusTotal, AbuseIPDB, URLhaus, Hybrid Analysis | **Not run.** |
| Safe link sandbox | **Not run.** No link in these collections is ever opened. |
| Domain registration records (RDAP) | Run on 20 December on a fixed sample of 200 messages. It changed no result. |

On the RDAP sample, 47 of 170 domain questions got an answer and 123 got none; most domains in mail this old are gone. That is not a fair test of the check: it is built to spot websites set up days before a scam, and these messages are months to years old.

## What was used while tuning

A test is only fair on messages that were not used to build what is being tested. We checked every message, by a hash of its words, against the repository's tests and samples and against the private sets used for tuning, including the ones added on 21 and 22 December.

| Check | Result |
| --- | --- |
| Messages that match a test or sample in this repository | 0 |
| Messages that match a private tuning set message, left out | 76 (41 ordinary emails, 34 ordinary texts, 1 spam text) |
| Nazario phishing emails read while tuning, kept and reported apart | 715 of 1,436 |
| 2002 ordinary emails used as a false alarm check while tuning, kept and reported apart | 2,557 of 4,069 |
| phishing_pot emails held back, then left out because we had opened them after all | 152 of 1,343 |
| UCI texts in the material the fuzzy signatures were built from, kept and reported apart | 4,331 of 4,467 ordinary, 576 of 628 spam |
| Exact copies within a collection, counted once | 598 (114 phishing, 40 ordinary emails, 326 ordinary texts, 118 spam texts) |
| Owner's inbox emails the word model learnt from, kept | 4,173 of 8,313. It can't change whether a message is flagged, only "Likely scam" |

The first version of this page said the Nazario emails were never used in tuning. That was true on 20 December. Later that day we split them by a hash and read missed emails from one half. The numbers for emails "we had not read" come from the other half, minus 5 emails that we had opened before the split.

## Limits

- **Old and public collections.** The public ordinary email is from 2002. It has none of today's sender checks, and most of it is mailing lists.
- **The AI model may have been trained on the public collections.** We can't check that.
- **The owner's inbox** covers today's mail, but it is one person's inbox and can't be shared, so nobody else can check it. No part of it is fully unseen, as explained above.
- **The inbox hand check** was done by us, not by an outside reviewer. Scams in the inbox that CatPhish did not flag were not looked for, so the inbox gives no catch rate.
- **One mailbox.** All the Nazario phishing went to one person's address, so it leans to the scams aimed at that kind of address.
- **Scams that are only a letter,** with no link and no attachment, are rare in these collections, so these numbers say little about them.
- **The reported scam texts** were marked by the people who reported them. Some are adverts or genuine notices.
- **The written ordinary texts** are invented, and by an AI model.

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

The three lists given to `prepare` are private, so this repository can't ship them. Without them, `prepare` still leaves out copies of the repository's own tests and samples. `report` then says "not checked" for any "never used in tuning" figure that needs a missing list, instead of treating the messages as unseen. The figures on this page were made with all three. The split of the Nazario emails into read and not read is not part of `report`: an email was in the half we read when the SHA-256 of its id is an even number. The phishing_pot, reported scam text, written text and 2,000-email AI tests are not in this tool either; they run the same scan from separate scripts.

`offline-in-container.sh` runs the scan in the app's Docker image with no network at all, a read-only root, and the code and data read-only; only `.benchmark-data/results/` is writable. `python -m tools.benchmark run` does the same scan without Docker. Either way, `run` also blocks every network connection from inside Python while it scans. SpamAssassin needs `spamd`, which is in the app's Docker image, and the word model needs `REPORTIT_BAYES_MODEL`; without them those rows say the part did not run, instead of showing it adding nothing. To measure your own inbox the same way, set `MAILBOX=FOLDER` (and `PRIVATE=FOLDER` for your tuning lists) and pass `--mailbox /mailbox --years 2022-2026 --known /private/...`. It reads the `.eml` files in memory and writes one line per email: a number, the year, the scores and the titles of the reasons, with no sender, address, subject, link, text or file name; `report --mailbox-scams FILE` then takes out the flagged ones you found to be real scams (one message number per line). Add `--known FILE` to `prepare` (one text or JSON line per message) to leave out messages from your own tuning sets.

The older `python -m tools.benchmark CORPUS` still measures a folder of your own `phish/` and `legit/` messages.

**Outside lookups and the AI review** run only on a fixed sample of at most 200 messages, and only when asked:

```sh
python -m tools.benchmark online --limit 200 --max-usd 2 [--no-ai] [--dry-run]
```

It never opens or follows a link. Each lookup service has a call cap and a pause between calls, set low enough to leave most of a free daily quota for real scans, and any connection to anything other than those services is refused. It stops the AI review before it could go past `--max-usd`, and records what it spent. On a server, `sh tools/benchmark/online-in-container.sh MAX_USD` runs it in a throwaway container that reads the server's existing settings file, so keys are never typed or printed. That container has a read-only root and read-only data, and can write only `.benchmark-data/results/`. Each lookup is counted as answered, no record, failed or skipped by the cap, from the call itself.

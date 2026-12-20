# Real-world benchmark

The [scorecard](./scorecard.md) is measured on 51 messages we wrote ourselves. That is useful for catching regressions, but it is not proof that CatPhish works on real mail. This page measures it on thousands of real, public messages instead, and checks what each part of the scan adds.

Measured on 20 December 2026, on main at `edf622c`.

## In short

- **Phishing email:** CatPhish flagged **49.4%** of 1,436 real phishing emails from 2022 to 2025 (95%: 46.8% to 52.0%), and called 25.8% of them "Likely scam". That is the scan alone, without the outside lookups, the safe link sandbox or the AI review that the live site adds.
- **Ordinary email:** it flagged **7.8%** of 4,069 ordinary emails (95%: 7.0% to 8.7%), and called only 0.3% "Likely scam". On the 1,512 of them that were never used while tuning, it was **6.9%** (95%: 5.8% to 8.3%). Almost all of these false alarms (298 of 318) were mailing-list or newsletter mail. This ordinary mail is from 2002, so the false alarm rate on today's mail is **not tested** here.
- **Spam texts:** it flagged **24.5%** of the 53 spam texts that were never used in tuning (95%: 14.9% to 37.6%). Across all 628 spam texts it was 40.1%, but most of those texts were also in the material CatPhish's fingerprints were made from, so that figure flatters it. This set is marketing spam, not scams.
- **Ordinary texts:** **no false alarms** on 4,467 ordinary texts (95%: 0.0% to 0.1%), or on the 307 never used in tuning (95%: 0.0% to 1.2%).
- **What earns its place:** for email, the sign-in checks, the scam story checks, the link checks, SpamAssassin, the attachment checks and the hidden text checks each catch scams nothing else catches. For texts, the fuzzy signatures do almost all the work. Several parts caught nothing on their own here; see [What each part adds](#what-each-part-adds).

## What we tested

| Collection | What it is | Messages used | Licence |
| --- | --- | --- | --- |
| [Nazario phishing corpus](https://monkey.org/~jose/phishing/), 2022 to 2025 | Real phishing emails sent to one person's mailbox | 1,436 | CC BY 4.0, Jose Nazario |
| [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/), easy_ham, easy_ham_2 and hard_ham | Real ordinary email from 2002, mostly mailing lists and newsletters | 4,069 | No formal licence; offered by the Apache SpamAssassin project for testing filters |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | Real text messages from around 2010 to 2012, marked spam or ordinary | 628 spam, 4,467 ordinary | CC BY 4.0, Almeida and Gomez Hidalgo |

The UCI texts are marked **spam**, not scam. Most of that spam is prize, ringtone and chat-line marketing. CatPhish is built to warn about scams, so its catch rate on this set is not a scam catch rate.

None of these files are in this repository. `python -m tools.benchmark fetch` downloads them from the addresses above into a folder that git ignores, and checks each file against a pinned SHA-256 before using it.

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

### Text messages

| | Result |
| --- | --- |
| Spam caught, all 628 | 40.1% (252 of 628; 95%: 36.4% to 44.0%) |
| Spam caught, with the fuzzy signatures off | 17.2% (108 of 628; 95%: 14.4% to 20.3%) |
| Spam caught, 53 texts never used in tuning | 24.5% (13 of 53; 95%: 14.9% to 37.6%) |
| False alarms, all 4,467 ordinary texts | 0.0% (0 of 4,467; 95%: 0.0% to 0.1%) |
| False alarms, 307 ordinary texts never used in tuning | 0.0% (0 of 307; 95%: 0.0% to 1.2%) |

The fair number for texts is the 24.5%, with its wide range: only 53 spam texts were never used in tuning.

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

**Texts** (628 spam, 4,467 ordinary): the fuzzy signatures make 144 catches nothing else makes (8 of them among the 53 texts never used in tuning), and the text story checks make 9. No other part caught a spam text on its own, and no part added a false alarm.

What this says, part by part:

- **Earn their place on email:** SpamAssassin (91 catches for 7 false alarms), the attachment checks (55 for 3), hidden or disguised text (41 for 0), the scam story checks (123 for 39) and the Sublime rules (10 for 0).
- **Catch a lot, and also cause most false alarms:** the sign-in checks (281 catches, 284 false alarms), the link checks (92 and 138) and the wording checks (23 and 111). Almost all of their false alarms are on mailing-list mail from 2002, which handles senders differently from today's mail, so this needs a test on modern ordinary mail before anything is changed.
- **Caught nothing on their own here:**
  - the fuzzy signatures on email (they were built mostly from texts),
  - the word model (by design it never flags a message on its own; it moved 169 phishing emails and 5 ordinary emails up to "Likely scam"),
  - text in pictures (only 93 emails had a picture to read),
  - the saved scam lists (3; the lists hold today's scam addresses, and these emails are up to four years old),
  - the paste-a-command check (no catches; 6 false alarms, all replies in one technical mailing-list thread; that kind of scam is newer than most of this set).
  These are worth keeping an eye on, not removing on this evidence alone: each targets something these old collections barely contain.
- **On texts,** the sender, lure, wording, link, hidden text and scam list checks caught nothing the others did not. Texts in this set are mostly marketing spam from around 2011, before most of today's text scams.

## Lookups and the AI review

LOOKUPS

## Overlap with what CatPhish was tuned on

A test only counts if the messages were not used to build or tune what is being tested. We checked every message against the repository's tests and samples and against the private sets used for tuning, by a hash of its words.

| Check | Result |
| --- | --- |
| Messages that match a test, sample or held-out message in this repository | 0 |
| Messages that match a private tuning set message, left out | 76 (41 ordinary emails, 34 ordinary texts, 1 spam text) |
| Exact copies within a collection, counted once | 598 (114 phishing, 40 ordinary emails, 326 ordinary texts, 118 spam texts) |
| Ordinary emails used as a false alarm check while tuning, kept and reported apart | 2,557 of 4,069 |
| Texts in the material the fuzzy signatures were built from, kept and reported apart | 4,160 of 4,467 ordinary, 575 of 628 spam |

The Nazario phishing emails were never used in tuning or in building the fingerprints. The SMS collection turned out to be almost entirely inside a larger collection that the fingerprints were built from, which is why the text results above are split.

## Limits

- **The ordinary email is from 2002, the phishing from 2022 to 2025.** Mail from 2002 has none of today's sender checks, and most of it is mailing lists. So the false alarm rate on modern ordinary mail is **untested** here, and could be higher or lower. The 7.8% should not be read as what a person would see in their inbox today.
- **Some ordinary mail was used in tuning.** 2,557 of the ordinary emails were used to check for false alarms while tuning, and to set the SpamAssassin and word model lines. Their rate is likely a little better than it would be on new mail; the 1,512 never used came out at 6.9%.
- **The texts are spam, not scams, and mostly from 2011.** Most were also in the fingerprint material. Only 53 spam texts are clean, so that rate has a wide range.
- **One mailbox.** All the phishing went to one person's address, so it leans to the scams aimed at that kind of address (mailbox, webmail and document lures).
- **No AI review, no outside lookups (except one), no sandbox.** The live site adds all three. See below for what was and was not run.
- **Old links.** Many links in a 2022 phishing email no longer exist. Lookups that ask about a website (its age, its reputation) get no answer or a different answer today, so they would look less useful on old mail than they are on a fresh one.
- **Fixed seed.** The online sample is drawn with seed 20261220, so a rerun picks the same messages.

## Running it yourself

```sh
python -m tools.benchmark fetch --lists   # downloads, checks SHA-256, saves today's scam lists
python -m tools.benchmark prepare         # reads the files with python -I, removes copies and overlaps
python -m tools.benchmark run --workers 3 # every message, then once per part switched off
python -m tools.benchmark report          # the tables on this page, with --json for raw numbers
```

`run` blocks every network connection while it scans. SpamAssassin needs `spamd`, which is in the app's Docker image, and the word model needs `REPORTIT_BAYES_MODEL`; without them those rows show that the part did not run. Add `--known FILE` to `prepare` (one text or JSON line per message) to leave out messages from your own tuning sets.

The older `python -m tools.benchmark CORPUS` still measures a folder of your own `phish/` and `legit/` messages.

**Outside lookups and the AI review** run only on a fixed sample of at most 200 messages, and only when asked:

```sh
python -m tools.benchmark online --limit 200 --max-usd 2 [--no-ai] [--dry-run]
```

It never opens or follows a link. Each lookup service has a call cap and a pause between calls, set low enough to leave most of a free daily quota for real scans, and any connection to anything other than those services is refused. It stops the AI review before it could go past `--max-usd`, and records what it spent. On a server, `tools/benchmark/online-in-container.sh MAX_USD` runs it in a throwaway container that reads the server's existing settings file, so keys are never typed or printed.

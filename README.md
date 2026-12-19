<p align="center">
  <a href="https://catphishai.com">
    <img src="./extension/icons/icon-128.png" width="80" height="80" alt="CatPhish AI logo" />
  </a>
</p>

<h1 align="center">CatPhish AI</h1>

<p align="center"><strong>Smells phishy? Ask the cat.</strong><br />AI-assisted scam detection for email and text, with every reason shown.</p>

<p align="center">
  <a href="https://chromewebstore.google.com/detail/odannfdijmddamkgnfgodpklipcpimoo"><strong>Chrome and Brave</strong></a> ·
  <a href="https://addons.mozilla.org/firefox/addon/catphish-ai-scam-email-checker/"><strong>Firefox</strong></a> ·
  <a href="https://catphishai.com/iphone">On your phone</a> ·
  <a href="https://catphishai.com/scan">Web scanner</a> ·
  <a href="https://catphishai.com/architecture">Architecture</a> ·
  <a href="./docs/README.md">Docs</a> ·
  <a href="./docs/self-hosting.md">Run your own</a> ·
  <a href="./.github/ISSUE_TEMPLATE/wrong_verdict.yml">Report a wrong verdict</a>
</p>

<p align="center">
  <a href="https://github.com/sahme24/catphish/actions/workflows/ci.yml"><img src="https://github.com/sahme24/catphish/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-e8892c" alt="MIT license" /></a>
</p>

<p align="center">
  <img src="./.github/readme/hero.png" width="100%" alt="The CatPhish landing page at night: a cat in a lit apartment window casts a glowing fishing line toward the water, beside the headline 'Know if that text is real.'" />
</p>

Everyone gets phishing emails and scam texts. Companies have a security team to look at them. Everyone else has a spam folder and a gut feeling.

CatPhish is a free, not-for-profit, open-source project. It reads a suspicious message the way an analyst would. It checks who really sent it, whether the sender's domain vouches for it, where selected links lead, and what the wording is trying to make you do. Then it gives you one plain result with every reason written out, so you learn the tells instead of just trusting a score.

<p align="center">
  <img src="./.github/readme/case.png" width="100%" alt="A CatPhish AI result for a fake Office 365 password email: a warning not to interact with the message, the reasons, a safe way to check and an action plan for a password scam" />
</p>

## What you get

- **Emails, texts and screenshots.** Paste a full email, paste a text message, or upload a screenshot of one. Screenshots are read with OCR and run through the same checks. On a phone it's two buttons, **Paste and check** and **Check a screenshot**, with nothing to install.
- **Every reason shown.** Each scan becomes a numbered case file with the findings in plain language, a risk score in the details, and the suspicious phrases highlighted right in the message.
- **Analyst-grade checks.** Over 40 checks across sender authentication (SPF, DKIM, DMARC), look-alike domains like `0ffice365` and `paypa1`, hidden link tricks, risky attachments, pressure language in 10 languages, and reputation lookups.
- **Isolated link previews.** On AI scans, CatPhish can follow a link in a locked-down browser on the server and show you a screenshot of where it lands. Basic scans never open links.
- **A second opinion from AI.** All 3 daily guest scans, and 10 scans a day with an account, get an AI review that weighs all the evidence and explains the verdict in plain English. The checks gather the facts; the AI never visits anything.
- **A plan, not just a score.** Results say *Likely scam*, *Be careful* or *Nothing found*, from the risk score. They never say "clean". *Nothing found* means the AI review and every check that ran found no warning signs. It is not a guarantee. If the AI review didn't run or a check couldn't finish, it says *Nothing found by our checks* and tells you the AI review didn't run. If the AI plays down a warning from our own checks, the result is *Be careful*. Under that is a short plan for the kind of scam it looks like (bank, parcel, tax, invoice, password, job, family emergency, crypto): what it wants, what to do in the next five minutes, what not to do, what to do if you already clicked, and who to contact.
- **An honest account of every scan.** Each result lists which checks ran, which were skipped and why, and exactly what left your device.
- **Works where you read mail.** The browser extension puts a small badge in the corner of the message you have open in Gmail or Outlook: one click checks it and shows the result and plan beside the message. Its popup checks pasted text or a link.
- **No account needed to start.** 3 free AI scans a day without an account. 10 a day with a free account. After 10 AI scans, basic scans keep going with no daily limit. An account also keeps your case history. Or add your own Claude or OpenRouter key on the website for as many AI scans as your key allows. Two exceptions: guests on extension 1.6 or 1.7.0 get AI on their first scan of the day only, and the iPhone shortcut doesn't use AI.
- **Private by design.** Message bodies are analysed and then discarded. CatPhish keeps the result and the defanged indicators, never the message. See the [privacy policy](https://catphishai.com/privacy).

## The daily limit

Hi, I'm Salman. I build CatPhish and keep it running, and it's free for everyone. Did it get one wrong? Tell me at catphish.support@gmail.com and I'll look into it. Need more AI scans? Add your own AI key on the website and scan as much as your key allows.

If you like CatPhish, I'd appreciate a star on this repository. It helps other people find it.

## Try it

Open **[CatPhish](https://catphishai.com)**, paste the message, and click **Scan**. To check an email properly, paste its full original source: in Gmail that's **⋮ → Show original**, and in Outlook it's **View → View message source**. The scan page shows you how.

You can also try it on the built-in samples, or from the terminal:

```bash
pip install -r requirements.txt
python -m threadline samples/phish-0ffice365.eml
python -m threadline samples/smish-cra.txt --sms --sender "+1 555 013 4477"
```

## Run it yourself

```bash
git clone https://github.com/sahme24/catphish
cd catphish
pip install -r requirements.txt
cp .env.example .env    # add a Google OAuth client to enable sign-in
uvicorn app:app         # then open http://127.0.0.1:8000
```

Every key is optional except Google sign-in, and lookups fail soft, so a missing or dead API never breaks a scan. [Self-hosting](./docs/self-hosting.md) covers the AI analyst, threat-intel keys, OCR and deploying with Docker.

## Documentation

- **Using it:** [How it works](./docs/how-it-works.md) · [Browser extension](./extension/README.md) · [Privacy policy](https://catphishai.com/privacy)
- **Running it:** [Self-hosting](./docs/self-hosting.md) · [VM deploy with Docker and Caddy](./deploy/README.md) · [Forward-to-scan email](./deploy/forward-to-scan.md)
- **Project:** [CONTRIBUTING.md](./CONTRIBUTING.md) · [SECURITY.md](./SECURITY.md) · [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)

## License

MIT. See [LICENSE](./LICENSE). The extension's two fonts, Figtree and Gabarito, are under the SIL Open Font License (in [`extension/fonts`](./extension/fonts)). If you run your own instance, use your own API keys and your own Google OAuth client.

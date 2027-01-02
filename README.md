<p align="center">
  <a href="https://catphishai.com">
    <img src="./extension/icons/icon-128.png" width="80" height="80" alt="CatPhish AI logo" />
  </a>
</p>

<h1 align="center">CatPhish AI</h1>

<p align="center"><strong>Smells phishy? Ask the cat.</strong><br />A free scam and phishing checker for email and texts, with every reason shown.</p>

<p align="center">
  <a href="https://catphishai.com"><strong>Check a message</strong></a> ·
  <a href="https://chromewebstore.google.com/detail/odannfdijmddamkgnfgodpklipcpimoo"><strong>Chrome and Brave</strong></a> ·
  <a href="https://addons.mozilla.org/firefox/addon/catphish-ai-scam-email-checker/"><strong>Firefox</strong></a> ·
  <a href="https://catphishai.com/iphone">On your iPhone</a> ·
  <a href="https://catphishai.com/guides">Scam guides</a> ·
  <a href="./docs/README.md">Docs</a> ·
  <a href="./docs/self-hosting.md">Run your own</a> ·
  <a href="./.github/ISSUE_TEMPLATE/wrong_verdict.yml">Report a wrong verdict</a>
</p>

<p align="center">
  <a href="https://github.com/sahme24/catphish/actions/workflows/ci.yml"><img src="https://github.com/sahme24/catphish/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-e8892c" alt="MIT license" /></a>
</p>

<p align="center">
  <img src="./.github/readme/hero.png" width="100%" alt="The CatPhish home page at night: a cat in a lit apartment window casts a glowing fishing line toward the water, beside the headline 'Open an email. Click the cat.', a line explaining that the cat sits in the corner of every email in Gmail and Outlook on the web, and two buttons, 'Add to Chrome' and 'Scan a message'." />
</p>

Everyone gets phishing emails and scam texts. Companies have a security team to look at them. Everyone else has a spam folder and a gut feeling.

CatPhish is a free, not-for-profit, open-source project. Show it a message you're not sure about and it gives you one plain answer, the reasons behind it, and what to do next.

<p align="center">
  <img src="./.github/readme/case.png" width="100%" alt="CatPhish in Gmail on a fake bank email titled 'Action required to keep your account open'. The CatPhish panel beside the message says 'Likely scam: Don't click or reply. Open the company's site yourself to check.' and lists what it checked: sender, wording and links." />
</p>

## What you get

- **A clear answer.** Every check ends in one of three results: **Likely scam**, **Be careful** or **Nothing found**. CatPhish never calls a message safe. *Nothing found* means our checks found no warning signs, not that the message is guaranteed to be real.
- **Every reason shown.** Under the answer, *What we checked* explains in plain words what looked wrong and what looked fine, so you learn to spot the next one yourself.
- **What to do next.** Results come with a short plan for the kind of scam it looks like (bank, parcel, tax, invoice, password, job, family emergency, crypto): what not to do, how to check safely, and what to do if you already clicked.
- **A look behind the link.** CatPhish can open a link in a separate browser on our server and show you a picture of the page, so you don't have to tap it yourself.
- **On your phone.** Open [catphishai.com](https://catphishai.com) and tap **Check a screenshot** or **Paste and check**. The check starts right away, with nothing to install. On Android you can also share a text or screenshot to CatPhish.
- **In Gmail and Outlook.** The browser extension for Chrome, Brave and Firefox puts a small CatPhish button on the email you have open. One click checks it and shows the result right beside the message. The toolbar button checks a pasted email, text, link or screenshot.
- **On the website.** Paste an email or a text, or upload a screenshot, at [catphishai.com](https://catphishai.com).
- **Short guides.** [Is this message real?](https://catphishai.com/guides) covers road tolls, parcels, tax offices and Interac e-Transfers. The facts come from official pages, and each guide links to them.
- **Free to start.** No account is needed to try it. A free account gives you more checks and keeps your history. You can add your own API key (Claude, OpenAI or Google) on the website and check as much as your key allows.
- **Private by design.** Your message is checked and then thrown away. CatPhish keeps the result, never the message. See the [privacy policy](https://catphishai.com/privacy).

## On your phone

Copy the message, open [catphishai.com](https://catphishai.com) and tap **Paste and check**. Or pick a screenshot. There's nothing to install.

<p align="center">
  <img src="./.github/readme/phone-ask.png" width="270" alt="catphishai.com on a phone. The headline says 'Copy a message. Ask the cat.' Below it are two large buttons, 'Check a screenshot' and 'Paste and check'." />
  &nbsp;&nbsp;
  <img src="./.github/readme/phone-answer.png" width="270" alt="The answer to a made-up parcel text on a phone: 'Likely scam. Don't click or reply. Open the company's site yourself to check.' Below it is the list of what was checked, with a red cross at the wording." />
</p>

## How well does it work?

We test it on thousands of real messages and publish the misses too. Measured on 23 December 2026, with the AI review:

| Real messages | Result |
| --- | --- |
| Phishing emails from public collections, 2022 to 2025 | **97.2%** caught (480 of 494) |
| Real smishing texts | **80.3%** caught (294 of 366) |
| Ordinary emails from a public collection | **0.5%** wrongly flagged (2 of 371) |
| Genuine texts that looked suspicious | **39.0%** wrongly flagged (41 of 105) |

That last row is the weak spot: CatPhish is too careful with genuine debt collectors and bank alerts. [How we tested](./docs/benchmark.md) has every number, and what each one can't tell you.

Checks alone, on recent messages (1 January 2027, no AI review):

| Recent messages | Result |
| - | - |
| Phishing emails in English, 2025 and 2026 | **67.7%** caught (130 of 192) |
| Phishing emails in other languages | **23.5%** caught (42 of 179) |
| Ordinary mailing list emails, 2025 and 2026 | **3.5%** wrongly flagged (455 of 13,184) |

Scams in other languages are where the checks alone do worst. We also checked more than 770,000 distinct messages and links offline, without sending any of them to an AI company. The [January 2027 results](./docs/benchmark.md#january-2027-recent-messages-checks-alone) have the rest.

**Read the research paper: [How we learned to trust CatPhish AI](https://catphishai.com/research).** It shows what CatPhish catches, what it misses, and how we tested it, in charts.

## The daily limit

Hi, I'm Salman. I build CatPhish and keep it running, and it's free for everyone. Did it get one wrong? Tell me at catphish.support@gmail.com and I'll look into it. Need more AI scans? Add your own AI key on the website and scan as much as your key allows.

If you like CatPhish, I'd appreciate a star on this repository. It helps other people find it.

## Try it

On a phone, open **[catphishai.com](https://catphishai.com)** and tap **Check a screenshot** or **Paste and check**. On a computer, paste the message on the [scan page](https://catphishai.com/scan) and click **Scan**. For the most complete check of an email, paste its full original: in Gmail that's **⋮ → Show original**, and in Outlook it's **View → View message source**. The scan page shows you how. Or install the extension and check emails right where you read them.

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

Every key is optional except Google sign-in. [Self-hosting](./docs/self-hosting.md) covers configuration and deploying with Docker.

## Documentation

- **Using it:** [Scam guides](https://catphishai.com/guides) · [Browser extension](./extension/README.md) · [How it works](./docs/how-it-works.md) · [How well it works](./docs/benchmark.md) · [Privacy policy](https://catphishai.com/privacy)
- **Running it:** [Self-hosting](./docs/self-hosting.md) · [VM deploy with Docker and Caddy](./deploy/README.md) · [Forward-to-scan email](./deploy/forward-to-scan.md)
- **Project:** [CONTRIBUTING.md](./CONTRIBUTING.md) · [SECURITY.md](./SECURITY.md) · [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)

## License

MIT. See [LICENSE](./LICENSE). The extension's two fonts, Figtree and Gabarito, are under the SIL Open Font License (in [`extension/fonts`](./extension/fonts)). If you run your own instance, use your own API keys and your own Google OAuth client.

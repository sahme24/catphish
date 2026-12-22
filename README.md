<p align="center">
  <a href="https://catphishai.com">
    <img src="./extension/icons/icon-128.png" width="80" height="80" alt="CatPhish AI logo" />
  </a>
</p>

<h1 align="center">CatPhish AI</h1>

<p align="center"><strong>Smells phishy? Ask the cat.</strong><br />A free scam and phishing checker for email and texts, with every reason shown.</p>

<p align="center">
  <a href="https://chromewebstore.google.com/detail/odannfdijmddamkgnfgodpklipcpimoo"><strong>Chrome and Brave</strong></a> ·
  <a href="https://addons.mozilla.org/firefox/addon/catphish-ai-scam-email-checker/"><strong>Firefox</strong></a> ·
  <a href="https://catphishai.com/iphone">iPhone Quick Check</a> ·
  <a href="https://catphishai.com/scan">Website</a> ·
  <a href="./docs/README.md">Docs</a> ·
  <a href="./docs/self-hosting.md">Run your own</a> ·
  <a href="./.github/ISSUE_TEMPLATE/wrong_verdict.yml">Report a wrong verdict</a>
</p>

<p align="center">
  <a href="https://github.com/sahme24/catphish/actions/workflows/ci.yml"><img src="https://github.com/sahme24/catphish/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-e8892c" alt="MIT license" /></a>
</p>

<p align="center">
  <img src="./.github/readme/hero.png" width="100%" alt="The CatPhish home page at night: a cat in a lit apartment window casts a glowing fishing line toward the water, beside the headline 'Open an email. Click the cat.', a line explaining that the cat sits in the corner of every email in Gmail and Outlook on the web, and two buttons, 'Scan a message' and 'See how it works'." />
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
- **In Gmail and Outlook.** The browser extension for Chrome, Brave and Firefox puts a small CatPhish button on the email you have open. One click checks it and shows the result right beside the message. The toolbar button checks a pasted email, text, link or screenshot.
- **On your iPhone.** The free Quick Check shortcut checks a screenshot or selected text straight from the Share menu. For a deeper look, it hands off to the website in one tap.
- **On the website.** Paste an email or a text, or upload a screenshot, at [catphishai.com](https://catphishai.com). On a phone it's two buttons, **Paste and check** and **Check a screenshot**, with nothing to install.
- **Free to start.** No account needed. A free account gives you more checks each day and keeps your history. You can also add your own API key (Claude, OpenAI or Google) on the website and check as much as your key allows.
- **Private by design.** Your message is checked and then thrown away. CatPhish keeps the result, never the message. See the [privacy policy](https://catphishai.com/privacy).

## The daily limit

Hi, I'm Salman. I build CatPhish and keep it running, and it's free for everyone. Did it get one wrong? Tell me at catphish.support@gmail.com and I'll look into it. Need more AI scans? Add your own AI key on the website and scan as much as your key allows.

If you like CatPhish, I'd appreciate a star on this repository. It helps other people find it.

## Try it

Open **[CatPhish](https://catphishai.com)**, paste the message, and click **Scan**. For the most complete check of an email, paste its full original: in Gmail that's **⋮ → Show original**, and in Outlook it's **View → View message source**. The scan page shows you how. Or install the extension and check emails right where you read them.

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

- **Using it:** [Browser extension](./extension/README.md) · [iPhone Quick Check](./docs/iphone-shortcut.md) · [How it works](./docs/how-it-works.md) · [Privacy policy](https://catphishai.com/privacy)
- **Running it:** [Self-hosting](./docs/self-hosting.md) · [VM deploy with Docker and Caddy](./deploy/README.md) · [Forward-to-scan email](./deploy/forward-to-scan.md)
- **Project:** [CONTRIBUTING.md](./CONTRIBUTING.md) · [SECURITY.md](./SECURITY.md) · [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)

## License

MIT. See [LICENSE](./LICENSE). The extension's two fonts, Figtree and Gabarito, are under the SIL Open Font License (in [`extension/fonts`](./extension/fonts)). If you run your own instance, use your own API keys and your own Google OAuth client.

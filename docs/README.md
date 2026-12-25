# CatPhish docs

## Using CatPhish

- [Check a message](https://catphishai.com): on a phone it's two buttons, **Check a screenshot** and **Paste and check**.
- [Scam guides](https://catphishai.com/guides): road tolls, parcels, tax offices and Interac e-Transfers, with facts from official pages.
- [How it works](./how-it-works.md): what gets checked, how the verdict is reached, and what CatPhish keeps.
- [How well it works](./benchmark.md): results on thousands of real messages, weak spots included.
- [Browser extension](../extension/README.md): scanning straight from Gmail or Outlook.
- [iPhone shortcut](./iphone-shortcut.md): for people who already added it. The website no longer needs it.
- [Privacy policy](https://catphishai.com/privacy)

## Running your own

- [Self-hosting](./self-hosting.md): local setup, configuration, the AI analyst, threat-intel keys and OCR.
- [VM deploy with Docker and Caddy](../deploy/README.md)
- [Forward-to-scan email](../deploy/forward-to-scan.md)

## Contributing

- [CONTRIBUTING.md](../CONTRIBUTING.md): what's welcome and how a PR gets merged.
- [SECURITY.md](../SECURITY.md): how to report a vulnerability privately.
- Measuring a change: `python -m tools.benchmark CORPUS` reports how many phish a corpus catches and how many clean messages it flags. CORPUS is a folder with `phish/` and `legit/` subfolders of `.eml` or `.txt` files.
- [Real-world benchmark](./benchmark.md): how CatPhish does on thousands of real public phishing emails, spam texts and ordinary messages, and what each part adds. Run it with `python -m tools.benchmark fetch`, `prepare`, `run` and `report`.
- [Scorecard](./scorecard.md): precision, recall, F1 and false alarms per channel on the held-out set. CI shows a fresh one on every pull request's run summary, with the change since main. Refresh the committed copy with `python tools/scorecard.py --write`.

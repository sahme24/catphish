# Testing CatPhish AI's verdicts

Run this before every change of model, effort or prompt. It answers one question: would people be worse off with the new one?

It sends labelled messages, scams and real ones, through the same steps as the live site: the built-in rules, then the AI, then the limits on how far the AI may lower a score. It then counts what the person would have been told.

**What it doesn't test.** No link is opened, no page screenshot is taken and no online lookup runs. The samples contain live phishing links, so the tool blocks every network connection except the one to the AI. The numbers cover the rules and the AI only.

## The release rule

A new model or prompt ships only if:

1. it misses no more scams than the current one, within the 95% interval, and
2. false alarms don't rise.

`compare` applies this rule and answers **ship**, **don't ship** or **can't tell**. "Can't tell" is not a pass: keep the current model, or test more messages. To say "no worse", the test has to be able to rule out a rise of 5 points or more in either mistake. That takes at least 54 real scams and 54 real legitimate messages, and more once the two models disagree on some. Cost and speed are shown beside the decision and never change it.

Work on the dev split. When a candidate passes there, confirm it once on the hidden split.

## How to run it

```bash
# 1. What would it cost? Free, no key needed.
python -m tools.evals run --set ~/catphish-data/set --split dev \
    --model claude-haiku-5-5 --effort high --dry-run

# 2. A small paid run first, to see the real cost per message.
python -m tools.evals run --set ~/catphish-data/set --split dev \
    --model claude-haiku-5-5 --effort high --limit 10 --max-usd 0.10

# 3. The same command without --limit carries on from there.
#    Do the same for the current model, then compare: current first, new second.
python -m tools.evals compare CURRENT.json NEW.json
```

Each run prints where it saved its results, by default `eval-results` next to the set. The tool refuses to save them inside this repository, because it is public.

A paid run reads its key from `ANTHROPIC_API_KEY`, or `OPENROUTER_API_KEY` for a model with a `/` in its name. **If that is the live site's account, the test spends the live site's balance.** When it runs out, the AI goes offline for everyone.

Run it on a machine that isn't busy. Reading the text in an image gives up after 10 seconds, so on a busy machine the rules can find less. The tool then refuses to carry on an older run, because the evidence no longer matches.

## The budget

`--max-usd` is required and is a hard limit for the results file, with earlier sessions included. Before each call the tool works out the most that call could cost: every token of the longest allowed answer, on the model and on the backup model that steps in after a refusal. If that doesn't fit in what is left, the call isn't made. So a run stops a little short of the limit. For Claude Sonnet 5.5, that's about $0.40 short.

Calls that time out may still be billed, so they count at their worst case. A run that is stopped, even by a crash, carries on when you give the same command again and never pays for the same answer twice. The one exception is a call that was under way during a crash: it counts in full and is asked again.

The costs are estimates from the prices in `threadline/ai.py`. Check them against the provider's price list before a paid run.

## Reading the report

- **Missed scams** are scams shown as clean. **False alarms** are real messages shown as suspicious or malicious. They are never added together.
- **Rules only** is what the person would see with no AI at all.
- **Harm points** weigh how bad each mistake is. A scam shown as clean is 10 and one shown as only suspicious is 2. A real message shown as malicious is 5 and as suspicious 2.
- **95%** is the range the true rate probably lies in. Small sets give wide ranges.
- **Repeated runs** (`--runs 3`) show how often the AI changes its mind about the same message. They don't count as extra messages. Use an odd number: `compare` counts a message as wrong when at least half of its runs were.
- **Synthetic messages** are always listed apart and never decide anything.
- If the AI refuses, times out or gives an unusable answer, the rules' verdict is counted, because that is what the person sees.
- Near-identical messages (the same `dupe_group`) count once.

## The hidden split

It is there for one honest check at the end. The tool prints totals only, never ids or text, and writes every use to `hidden-uses.jsonl` next to the set. If that list gets long, the split is no longer a surprise and needs replacing.

## Models through OpenRouter

These go to another company, so they may only see samples that are already public. Name the allowed sources with `--public-sources`; everything else is kept back. They always run at `--effort medium`, because that is what `threadline/openrouter.py` asks for.

## The set

`manifest.jsonl` has one JSON object per line: `id`, `path`, `channel` (email or sms), `label` (phish or legit), `source`, `difficulty` (easy, medium or hard), `synthetic`, `dupe_group`, `split` (dev or hidden) and `sha256`. The tool stops if a file no longer matches its `sha256`. Never commit real samples to this repository.

# The learning loop: CatPhish's own models, retrained every week

CatPhish has two models of its own that can learn from new confirmed reports.
Both run on the same machine as the server, and both start as a **capped**
signal: they can make a warning stronger, never start one.

| Model | What it is | What learns each week | Live through |
|---|---|---|---|
| Word model ("Bayes") | Naive Bayes over hashed words, file format of `threadline/bayes.py` | Retrained from scratch on every example so far | `REPORTIT_BAYES_MODEL` (branch `feat/live-detection`) |
| Local language model | Any chat model on a local OpenAI-compatible server (llama.cpp's llama-server, LM Studio, ...), asked "how likely a scam, 0 to 100" | Its few-shot examples, picked from the newest confirmations | `REPORTIT_LOCAL_LLM_URL` and `REPORTIT_LOCAL_LLM_STATE` (`threadline/local_llm.py`) |

The language model's own weights don't change. A real fine-tune (even LoRA) of
a 1 to 3 billion parameter model on this 4-core laptop with no GPU would take
many hours per pass, and these servers only serve models; they don't train them.
What changes is what the model is shown, and whether it is trusted.

## One week

`python -m learning.weekly run` (the `deploy/learning` timer runs it on Sunday at 03:30):

1. **Collect.** New confirmed messages go in `~/catphish-data/learning/inbox/`:
   `scam/` and `legit/` hold one message per file (`.eml` or text), or put
   `{"text", "label"}` lines in any `.jsonl` file. Copies are dropped, and so is
   anything in the repository's held-out set (`tests/holdout`), so the set that
   judges a model never trains it.
2. **Retrain.** The word model is trained on the pool, except 1 in 5 examples
   (picked by a hash of the text) kept back as the private check set. A word
   from private mail only counts if 5 or more private messages have it.
3. **Refresh the few-shot examples**, if the local model server answers: 3 scams
   and 3 ordinary messages, newest first.
4. **Judge** the candidate against the live version, on the held-out set
   through `tools/eval_gate.py`'s own code, and on the private check set. It
   goes live only if, on both, it flags **no more** ordinary messages, misses
   no scam the live version caught, and is better somewhere. The live scan
   with the candidate added at capped weight must still pass the eval gate.
5. **Full weight** is judged again every week, for whatever is live after the
   run. It is earned only when the scan with the model at full weight
   passes the eval gate, and the model alone flags 2% or fewer of the private
   ordinary check messages. Until then it stays capped, and a week that no
   longer shows it, or can't ask the model server, puts it back to capped.
   This check runs every week, even with no new reports.
6. **Keep everything.** Every version stays in `versions/`, with its numbers
   in `card.json`. `python -m learning.weekly rollback bayes` (or `llm`) puts
   back whatever was live before the last promotion or change of weight
   (each is its own entry in `history.jsonl`), and prints the mode. A rollback
   can lower the weight, never raise it. Each run writes `runs/<time>.md`.

## Setup on this machine

```sh
# 1. A local model server with an OpenAI-compatible API on 127.0.0.1:1234.
#    The plan is llama.cpp's llama-server (MIT), pending the owner's OK and a
#    Security Lead scan:  llama-server -m <small-instruct>.gguf --host 127.0.0.1 --port 1234
#    LM Studio or any other OpenAI-compatible local server works the same way.
# 2. The first word model, so new ones have something to beat:
python -m learning.weekly adopt bayes ~/catphish-data/models/bayes-logistic.json --note "first owner-mail model"
# 3. What it has learned from so far:
python -m learning.weekly seed ~/catphish-data/private-owner/owner_mail.jsonl --source owner-hotmail
# 4. Point the server at the live copies:
REPORTIT_BAYES_MODEL=~/catphish-data/learning/current/bayes.json
REPORTIT_LOCAL_LLM_URL=http://127.0.0.1:1234/v1
REPORTIT_LOCAL_LLM_STATE=~/catphish-data/learning/current/llm.json
```

`REPORTIT_LOCAL_LLM_URL` must be this machine (127.0.0.1, localhost or ::1):
any other address is refused, so no message leaves the computer this way. A
server elsewhere (the hosted site) only gets the local model if a model server runs
on that server too.

## Privacy

- The registry (`CATPHISH_LEARNING_DIR`, default `~/catphish-data/learning`)
  refuses to live inside a git checkout. Folders are 700 and files 600.
- The word model holds BLAKE2b hashes of words under a random key, never the
  words. The few-shot state does hold short message excerpts: it never leaves
  the machine, and only a number comes back from the model.
- The server stores no message text. A "Yes, right" or "Wrong, it's a scam"
  rating is kept as a label only, so ratings on the site can't be learned from
  yet: someone has to put the message itself in the inbox.

## What it doesn't do yet

- Learn from site users' ratings on its own (the text isn't kept; an opt-in
  "send this message to teach CatPhish" is an owner decision).
- Serve the word model on `main`: `threadline/bayes.py` and the tokenizer it
  needs are on `feat/live-detection`. Until that merges, new word models are
  measured with a stand-in tokenizer and the registry refuses to make them live.
- Fine-tune the language model's weights.

## Live cost

A scan waits at most `REPORTIT_LOCAL_LLM_TIMEOUT` seconds for the model
(default 2.5, at most 5), and only one scan asks at a time: a scan that finds
the model busy goes on without it. Any error leaves the scan as it was.
